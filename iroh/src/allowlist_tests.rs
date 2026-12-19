use std::collections::BTreeSet;

use iroh::SecretKey;

use super::*;
use crate::pairing::tests::scratch;
use crate::pairing::{now_secs, Token};

fn set(ids: &[&str]) -> BTreeSet<String> {
    ids.iter().map(|s| s.to_string()).collect()
}

fn id(n: u8) -> String {
    format!("{n:02x}").repeat(32)
}

/// A store with one paired client (redeemed through a real invitation), and the helper's id.
fn store_with_client(name: &str) -> (Store, String, String) {
    let store = Store::open(&scratch(name)).unwrap();
    let gateway = SecretKey::generate().public().to_string();
    let client = SecretKey::generate().public();
    let token: Token = store.mint("laptop", now_secs()).unwrap();
    store.redeem(&token, client, now_secs()).unwrap();
    (store, gateway, client.to_string())
}

#[test]
fn the_plan_adds_what_is_wanted_and_removes_only_what_it_added() {
    let listed = set(&[&id(1), &id(2), &id(3)]);
    let wanted = set(&[&id(1), &id(4)]);
    // id(2) was added by this helper and is no longer wanted; id(3) was listed by hand.
    let added = set(&[&id(1), &id(2)]);
    let plan = plan(&listed, &wanted, &added);
    assert_eq!(plan.add, set(&[&id(4)]));
    assert_eq!(plan.remove, set(&[&id(2)]));
    assert!(!plan.remove.contains(&id(3)));
}

#[test]
fn a_sync_lists_the_gateway_and_the_paired_key_and_records_them() {
    let (store, gateway, client) = store_with_client("sync-adds");
    let sink = FileSink::in_store(&store);
    let first = sync(&store, &gateway, &sink).unwrap();
    assert_eq!(
        first,
        Outcome {
            added: 2,
            removed: 0
        }
    );
    assert_eq!(sink.read().unwrap(), set(&[&gateway, &client]));
    // Nothing changed: nothing is written.
    assert_eq!(sync(&store, &gateway, &sink).unwrap(), Outcome::default());
}

#[test]
fn a_revoked_key_leaves_the_list_but_a_hand_listed_key_stays() {
    let (store, gateway, client) = store_with_client("sync-revoke");
    let sink = FileSink::in_store(&store);
    // The operator listed a key by hand before the helper ran.
    let by_hand = id(9);
    sink.write(&set(&[&by_hand])).unwrap();
    sync(&store, &gateway, &sink).unwrap();
    assert_eq!(sink.read().unwrap(), set(&[&gateway, &client, &by_hand]));
    store.revoke("laptop").unwrap();
    let after = sync(&store, &gateway, &sink).unwrap();
    assert_eq!(
        after,
        Outcome {
            added: 0,
            removed: 1
        }
    );
    assert_eq!(sink.read().unwrap(), set(&[&gateway, &by_hand]));
}

#[test]
fn a_key_listed_by_hand_before_it_paired_is_never_recorded_so_never_removed() {
    let (store, gateway, client) = store_with_client("sync-prelisted");
    let sink = FileSink::in_store(&store);
    // The operator allow-listed the client by hand before its first pairing.
    sink.write(&set(&[&client])).unwrap();
    sync(&store, &gateway, &sink).unwrap();
    store.revoke("laptop").unwrap();
    sync(&store, &gateway, &sink).unwrap();
    assert!(sink.read().unwrap().contains(&client));
}

#[test]
fn the_rendered_list_reads_back_and_junk_is_refused() {
    let ids = set(&[&id(1), &id(2)]);
    let text = render(&ids);
    assert!(text.starts_with('#'));
    assert_eq!(parse_list(&text).unwrap(), ids);
    assert!(parse_list("# x\nnot-a-key\n").is_none());
    assert!(parse_list(&id(0xab).to_uppercase()).is_none());
}

#[test]
fn the_words_of_the_toggle() {
    assert_eq!(Mode::default(), Mode::Off);
    assert_eq!(Mode::from_word("local"), Some(Mode::Local));
    assert_eq!(Mode::from_word("cloud"), Some(Mode::Cloud));
    assert_eq!(Mode::from_word("on"), None);
}

#[test]
fn the_cloud_stub_refuses_and_records_nothing() {
    let (store, gateway, _client) = store_with_client("sync-cloud-stub");
    let err = sync(&store, &gateway, &CloudSink).unwrap_err();
    assert!(matches!(err, SyncError::NotAccepted), "{err}");
    assert!(!store.dir().join(LEDGER_FILE).exists());
}

/// The cloud write path's test: it stays a stub until its design is accepted.
/// Un-ignore it with the real sink.
#[test]
#[ignore = "waits until the relay allow-list's cloud path is designed and accepted"]
fn the_cloud_sink_writes_the_relays_list() {
    let (store, gateway, client) = store_with_client("sync-cloud-red");
    let outcome = sync(&store, &gateway, &CloudSink).unwrap();
    assert_eq!(outcome.added, 2);
    assert_eq!(CloudSink.read().unwrap(), set(&[&gateway, &client]));
}

/// The helper's own allow-list holds a sensitive row to today's pins, as the admit does: a brain
/// attested by an unpinned key is not wanted. `wanted_with` (the mode alone) lists it, as it always did.
#[test]
fn the_wanted_keys_hold_a_sensitive_row_to_todays_pins() {
    use std::os::unix::fs::PermissionsExt;
    let store = Store::open(&scratch("wanted-pins")).unwrap();
    let gateway = SecretKey::generate().public().to_string();
    let (pinned, other) = (vec![0xA1u8; 32], vec![0xB2u8; 32]);
    let row = |label: &str, id: &str, key: &[u8]| {
        serde_json::json!({"label": label, "endpoint_id": id, "role": "brain",
            "grants": {"alpns": [], "services": []},
            "attestation": {"kind": "ed25519", "public_key": reach_core::hex::hex(key),
                "signature": "00".repeat(64), "attested_at": 5},
            "paired_at": 5, "last_seen": 6})
    };
    let (kept, stranded) = (id(1), id(2));
    let file = store.dir().join("paired.json");
    std::fs::write(
        &file,
        serde_json::json!({"version": 3, "rows": [
            row("kept", &kept, &pinned), row("stranded", &stranded, &other)]})
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let pins = crate::attest::AttestPolicy {
        keys: vec![pinned],
        ..crate::attest::AttestPolicy::sensitive()
    };
    let under = wanted_under(&store, &gateway, &[], &pins).unwrap();
    assert!(
        under.contains(&kept) && !under.contains(&stranded),
        "{under:?}"
    );
    let by_mode = wanted_with(&store, &gateway, &[], AttestMode::Sensitive).unwrap();
    assert!(by_mode.contains(&stranded), "the mode alone asks no pins");
}
