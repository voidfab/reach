use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

/// A fresh state root under the crate's short relative `.t` folder (never the system temp folder).
pub(crate) fn scratch(name: &str) -> PathBuf {
    crate::client::stand_in::sweep_scratch_once();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = PathBuf::from(".t").join(format!("u{}-{n}-{name}", std::process::id()));
    let _gone = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn old_scratch_folders_are_swept_and_fresh_ones_are_kept() {
    use crate::client::stand_in::sweep_scratch;
    let root = scratch("sweep");
    let (old, fresh) = (root.join("old-run"), root.join("fresh-run"));
    for dir in [&old, &fresh] {
        fs::create_dir_all(dir.join("state")).unwrap();
        fs::write(dir.join("state/file"), b"x").unwrap();
    }
    let two_days_ago = SystemTime::now() - std::time::Duration::from_secs(2 * 24 * 60 * 60);
    File::open(&old)
        .unwrap()
        .set_modified(two_days_ago)
        .unwrap();
    let day = std::time::Duration::from_secs(24 * 60 * 60);
    assert_eq!(sweep_scratch(&root, day), 1);
    assert!(!old.exists());
    assert!(fresh.join("state/file").exists());
    // A folder that is not there is nothing to sweep.
    assert_eq!(sweep_scratch(&root.join("absent"), day), 0);
    let _gone = fs::remove_dir_all(&root);
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

fn client() -> EndpointId {
    SecretKey::generate().public()
}

/// A stand-in for a device's hardware key (Ed25519, as a YubiKey PIV slot from firmware 5.7 signs).
fn signed_by(hardware: &SecretKey, statement: &[u8]) -> Signed {
    Signed {
        kind: crate::attest::AttestKind::Ed25519,
        public_key: hardware.public().as_bytes().to_vec(),
        signature: hardware.sign(statement).to_bytes().to_vec(),
    }
}

/// Redeem with an attestation from a fresh stand-in hardware key, under `sensitive`.
fn redeem_attested(
    store: &Store,
    token: &Token,
    key: EndpointId,
    now: u64,
) -> Result<String, Refusal> {
    let said = crate::attest::statement(key, client(), token);
    let signed = signed_by(&SecretKey::generate(), &said);
    store.redeem_with(
        token,
        key,
        &said,
        Some(&signed),
        &AttestPolicy::unpinned(),
        now,
    )
}

#[test]
fn the_secret_key_is_made_once_and_kept_owner_only() {
    let store = Store::open(&scratch("key")).unwrap();
    let first = store.secret_key().unwrap();
    let again = store.secret_key().unwrap();
    assert_eq!(first.public(), again.public());
    assert_eq!(mode(&store.dir().join(SECRET_FILE)), 0o600);
    assert_eq!(mode(store.dir()), 0o700);
    // The public id beside it: hex, 0644, the secret nowhere in it.
    let id_path = store.dir().join(ENDPOINT_ID_FILE);
    let id = fs::read_to_string(&id_path).unwrap();
    assert_eq!(id.trim(), first.public().to_string());
    assert_eq!(id.trim().len(), 64);
    assert_eq!(mode(&id_path), 0o644);
    assert!(!id.contains(&hex(&first.to_bytes())));
}

#[test]
fn a_key_file_readable_by_others_is_refused() {
    let store = Store::open(&scratch("exposed")).unwrap();
    store.secret_key().unwrap();
    let path = store.dir().join(SECRET_FILE);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(store.secret_key(), Err(StoreError::Exposed(_))));
}

#[test]
fn an_invitation_pairs_one_client_once() {
    let store = Store::open(&scratch("once")).unwrap();
    let token = store.mint("laptop", 1_000).unwrap();
    let laptop = client();
    assert_eq!(store.redeem(&token, laptop, 1_010).unwrap(), "laptop");
    assert_eq!(store.label_of(laptop).unwrap().as_deref(), Some("laptop"));
    // One use: the same token is unknown the second time, for any key.
    assert_eq!(store.redeem(&token, client(), 1_020), Err(Refusal::Unknown));
    assert_eq!(mode(&store.dir().join(PAIRED_FILE)), 0o600);
    assert_eq!(mode(&store.dir().join(INVITATIONS_FILE)), 0o600);
}

#[test]
fn an_invitation_expires_after_ten_minutes_and_is_spent_by_the_try() {
    let store = Store::open(&scratch("expiry")).unwrap();
    let token = store.mint("phone", 1_000).unwrap();
    let late = 1_000 + INVITE_TTL_SECS;
    assert_eq!(store.redeem(&token, client(), late), Err(Refusal::Expired));
    assert_eq!(store.redeem(&token, client(), 1_001), Err(Refusal::Unknown));
    assert!(store.paired().unwrap().is_empty());
}

#[test]
fn the_token_itself_is_never_stored() {
    let store = Store::open(&scratch("hash")).unwrap();
    let token = store.mint("tablet", 1_000).unwrap();
    let text = fs::read_to_string(store.dir().join(INVITATIONS_FILE)).unwrap();
    assert!(!text.contains(&hex(&token.0)));
    assert!(text.contains(&token.hash_hex()));
}

#[test]
fn labels_are_fleet_labels_and_a_paired_label_is_not_reissued() {
    let store = Store::open(&scratch("labels")).unwrap();
    for bad in ["", " lead", "a/b", "x\ny", &"x".repeat(MAX_LABEL + 1)] {
        assert!(
            matches!(store.mint(bad, 1), Err(StoreError::BadLabel)),
            "{bad:?}"
        );
    }
    let token = store.mint("study mac", 1).unwrap();
    store.redeem(&token, client(), 2).unwrap();
    assert!(matches!(
        store.mint("study mac", 3),
        Err(StoreError::LabelTaken)
    ));
}

#[test]
fn a_key_already_paired_cannot_take_a_second_label() {
    let store = Store::open(&scratch("twice")).unwrap();
    let key = client();
    let first = store.mint("one", 1).unwrap();
    let second = store.mint("two", 1).unwrap();
    store.redeem(&first, key, 2).unwrap();
    assert_eq!(store.redeem(&second, key, 3), Err(Refusal::AlreadyPaired));
}

#[test]
fn paired_rows_carry_labels_and_times_but_no_key() {
    let store = Store::open(&scratch("rows")).unwrap();
    let key = client();
    let token = store.mint("laptop", 10).unwrap();
    store.redeem(&token, key, 20).unwrap();
    store.touch(key, 30).unwrap();
    let rows = store.paired_rows().unwrap();
    assert_eq!(
        rows,
        vec![PairedRow {
            label: "laptop".into(),
            role: Role::Client,
            grants: ["ws", "relay", "quic", "acp", "voice", "avatar"]
                .map(String::from)
                .to_vec(),
            custody: "unattested",
            passkey: false,
            paired_at: 20,
            last_seen: 30
        }]
    );
    let json = serde_json::to_string(&rows).unwrap();
    assert!(!json.contains(&key.to_string()));
}

#[test]
fn revoke_removes_the_key_and_says_which() {
    let store = Store::open(&scratch("revoke")).unwrap();
    let key = client();
    let token = store.mint("laptop", 1).unwrap();
    store.redeem(&token, key, 2).unwrap();
    assert_eq!(store.revoke("laptop").unwrap(), Some(peer_id(key)));
    assert_eq!(store.revoke("laptop").unwrap(), None);
    assert_eq!(store.label_of(key).unwrap(), None);
}

#[test]
fn an_invitation_round_trips_its_text_and_hides_in_debug() {
    let key = SecretKey::generate();
    let relay: RelayUrl = "https://relay.reach.invalid".parse().unwrap();
    let invitation = Invitation {
        token: Token::generate(),
        gateway: EndpointAddr::new(key.public()).with_relay_url(relay),
    };
    let text = invitation.to_string();
    assert!(text.starts_with("vulpine-reach:1:"));
    assert_eq!(text.parse::<Invitation>().unwrap(), invitation);
    assert_eq!(format!("{invitation:?}"), "Invitation(..)");
    assert!("vulpine-reach:1:zz".parse::<Invitation>().is_err());
    let bare = Invitation {
        token: Token::generate(),
        gateway: EndpointAddr::new(key.public()),
    };
    assert_eq!(bare.to_string().parse::<Invitation>().unwrap(), bare);
}

#[test]
fn an_invitation_with_lan_addresses_is_version_2_and_round_trips() {
    let key = SecretKey::generate();
    let relay: RelayUrl = "https://relay.reach.invalid".parse().unwrap();
    let lan: std::net::SocketAddr = "192.0.2.20:7842".parse().unwrap();
    let invitation = Invitation {
        token: Token::generate(),
        gateway: EndpointAddr::new(key.public())
            .with_relay_url(relay)
            .with_ip_addr(lan),
    };
    let text = invitation.to_string();
    assert!(text.starts_with("vulpine-reach:2:"), "{text:?}");
    assert!(text.contains(":192.0.2.20-7842:https://"));
    assert_eq!(text.parse::<Invitation>().unwrap(), invitation);
    // No relay: the LAN alone.
    let lan_only = Invitation {
        token: Token::generate(),
        gateway: EndpointAddr::new(key.public()).with_ip_addr(lan),
    };
    assert!(lan_only.to_string().ends_with("-7842:"));
    assert_eq!(
        lan_only.to_string().parse::<Invitation>().unwrap(),
        lan_only
    );
    // An IPv6 address does not travel: the invitation stays version 1.
    let v6 = Invitation {
        token: Token::generate(),
        gateway: EndpointAddr::new(key.public()).with_ip_addr("[fd00::1]:7842".parse().unwrap()),
    };
    assert!(v6.to_string().starts_with("vulpine-reach:1:"));
    // A version 2 text without its address field, or with junk there, is refused.
    let token = "ab".repeat(32);
    let id = key.public();
    assert!(format!("vulpine-reach:2:{token}:{id}:https://r.invalid/")
        .parse::<Invitation>()
        .is_err());
    assert!(format!("vulpine-reach:2:{token}:{id}::https://r.invalid/")
        .parse::<Invitation>()
        .is_err());
}

#[test]
fn gateway_json_keeps_the_direct_addresses() {
    let store = Store::open(&scratch("gateway-direct")).unwrap();
    let key = SecretKey::generate();
    let lan: std::net::SocketAddr = "198.51.100.5:7842".parse().unwrap();
    let addr = EndpointAddr::new(key.public())
        .with_relay_url("https://relay.reach.invalid".parse().unwrap())
        .with_ip_addr(lan);
    store.save_gateway("laptop", &addr).unwrap();
    let (label, back) = store.gateway().unwrap().unwrap();
    assert_eq!(label, "laptop");
    assert_eq!(back, addr);
}

#[test]
fn a_client_remembers_its_gateway() {
    let store = Store::open(&scratch("gateway")).unwrap();
    assert!(store.gateway().unwrap().is_none());
    let relay: RelayUrl = "https://relay.reach.invalid".parse().unwrap();
    let addr = EndpointAddr::new(client()).with_relay_url(relay);
    store.save_gateway("hub", &addr).unwrap();
    assert_eq!(store.gateway().unwrap(), Some(("hub".to_string(), addr)));
    assert_eq!(mode(&store.dir().join(GATEWAY_FILE)), 0o600);
}

// Paired.json version 2, roles and grants, the migration both ways.

/// The first reader, exactly as it was (`PairedFile {version, paired}` with serde's default of ignoring unknown
/// fields): the
/// shape a binary from before roles would parse a version 2 file with.
#[derive(Debug, Deserialize)]
struct S3PairedFile {
    version: u32,
    paired: Vec<S3Paired>,
}

/// The fields this test does not read carry a leading underscore and their first names.
#[derive(Debug, Deserialize)]
struct S3Paired {
    label: String,
    #[serde(rename = "endpoint_id")]
    _endpoint_id: String,
    #[serde(rename = "paired_at")]
    _paired_at: u64,
    #[serde(rename = "last_seen")]
    _last_seen: u64,
}

/// The first invitations reader.
#[derive(Debug, Deserialize)]
struct S3InvitationsFile {
    #[serde(rename = "version")]
    _version: u32,
    #[serde(rename = "invitations")]
    _invitations: Vec<serde_json::Value>,
}

fn write_private(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

fn v1_file(rows: &[(&str, EndpointId)]) -> String {
    let paired: Vec<_> = rows
        .iter()
        .map(|(label, id)| {
            serde_json::json!({"label": label, "endpoint_id": id.to_string(), "paired_at": 5, "last_seen": 6})
        })
        .collect();
    serde_json::json!({"version": 1, "paired": paired}).to_string()
}

#[test]
fn a_version_1_file_reads_as_clients_with_todays_grants_and_upgrades_on_write() {
    let store = Store::open(&scratch("v1")).unwrap();
    let laptop = client();
    let path = store.dir().join(PAIRED_FILE);
    write_private(&path, &v1_file(&[("laptop", laptop)]));
    let row = store.row_of(laptop).unwrap().unwrap();
    assert_eq!(row.role, Role::Client);
    assert_eq!(row.grants, Grants::legacy_client());
    assert!(row.grants.allows_service(crate::Proto::Tcp, "ssh"));
    // A row from before custody is marked so; re-pair needed, and as an ssh row it is not admissible.
    assert!(row.pre_custody);
    assert_eq!(row.custody(), "pre-custody");
    assert!(!row.admissible(AttestMode::Sensitive));
    assert!(row.admissible(AttestMode::Off));
    // Reading never rewrites; the first write (the accept rule's touch) writes version 3 under `rows`.
    assert!(fs::read_to_string(&path).unwrap().contains("\"paired\""));
    store.touch(laptop, 7).unwrap();
    let text = fs::read_to_string(&path).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["version"], 3);
    assert!(json.get("paired").is_none());
    assert_eq!(json["rows"][0]["role"], "client");
    assert_eq!(json["rows"][0]["pre_custody"], true);
    assert_eq!(
        store.row_of(laptop).unwrap().unwrap().grants,
        Grants::legacy_client()
    );
}

#[test]
fn an_s3_reader_refuses_a_version_2_file_and_invitations() {
    let store = Store::open(&scratch("s3reader")).unwrap();
    let token = store.mint("laptop", 1).unwrap();
    store.redeem(&token, client(), 2).unwrap();
    store
        .mint_as("brain host", Role::Brain, Grants::for_role(Role::Brain), 3)
        .unwrap();
    let paired = fs::read_to_string(store.dir().join(PAIRED_FILE)).unwrap();
    assert!(serde_json::from_str::<S3PairedFile>(&paired).is_err());
    let invitations = fs::read_to_string(store.dir().join(INVITATIONS_FILE)).unwrap();
    assert!(serde_json::from_str::<S3InvitationsFile>(&invitations).is_err());
}

#[test]
fn a_version_2_file_that_widens_a_role_is_refused_whole() {
    let store = Store::open(&scratch("widen")).unwrap();
    let path = store.dir().join(PAIRED_FILE);
    let (a, b) = (client(), client());
    let row = |label: &str, id: EndpointId, role: &str, alpns: &[&str]| {
        serde_json::json!({"label": label, "endpoint_id": id.to_string(), "role": role,
            "grants": {"alpns": alpns, "services": []}, "paired_at": 1, "last_seen": 1})
    };
    let good = row("laptop", a, "client", &["vulpine/ws/1"]);
    let file =
        |rows: Vec<serde_json::Value>| serde_json::json!({"version": 2, "rows": rows}).to_string();
    write_private(&path, &file(vec![good.clone()]));
    assert!(store.row_of(a).unwrap().is_some());
    for bad in [
        row("brain", b, "brain", &["vulpine/brain/1", "vulpine/tcp/1"]),
        row("signer", b, "agent-signer", &["vulpine/ws/1"]),
        row("x", b, "admin", &["vulpine/ws/1"]),
        row("laptop", b, "client", &["vulpine/ws/1"]),
    ] {
        write_private(&path, &file(vec![good.clone(), bad]));
        // One bad row refuses the whole file: the good row's key is not admitted either.
        assert!(matches!(store.row_of(a), Err(StoreError::Corrupt(_))));
    }
    let mut extra = good.clone();
    extra["attestation"] = serde_json::json!(null);
    write_private(&path, &file(vec![extra]));
    assert!(store.row_of(a).is_err());
    write_private(
        &path,
        &serde_json::json!({"version": 4, "rows": []}).to_string(),
    );
    assert!(store.row_of(a).is_err());
}

/// A version 3 row as a porter writes it, with `alpns` as its grants.
fn v3_row(label: &str, id: EndpointId, role: &str, alpns: &[&str]) -> serde_json::Value {
    serde_json::json!({"label": label, "endpoint_id": id.to_string(), "role": role,
        "grants": {"alpns": alpns, "services": []}, "paired_at": 1, "last_seen": 1})
}

fn v3_file(rows: Vec<serde_json::Value>) -> String {
    serde_json::json!({"version": 3, "rows": rows}).to_string()
}

/// A row a newer porter wrote, with a grant word this one does not know.
fn newer_row(label: &str, id: EndpointId) -> serde_json::Value {
    v3_row(label, id, "client", &["vulpine/ws/1", "vulpine/tomorrow/1"])
}

#[test]
fn a_row_with_an_unknown_grant_word_is_skipped_and_the_rest_are_read() {
    let store = Store::open(&scratch("skip")).unwrap();
    let path = store.dir().join(PAIRED_FILE);
    let (a, b, c) = (client(), client(), client());
    write_private(
        &path,
        &v3_file(vec![
            v3_row("laptop", a, "client", &["vulpine/ws/1"]),
            newer_row("tablet", b),
            v3_row("phone", c, "client", &["vulpine/ws/1"]),
        ]),
    );
    assert_eq!(store.label_of(a).unwrap().as_deref(), Some("laptop"));
    assert_eq!(store.label_of(c).unwrap().as_deref(), Some("phone"));
    // The skipped row's key is not paired here: it is refused as any unknown key is.
    assert!(store.row_of(b).unwrap().is_none());
    assert_eq!(store.paired().unwrap().len(), 2);
    assert_eq!(store.skipped().unwrap(), ["tablet"]);
}

#[test]
fn a_skipped_row_is_kept_as_written_through_this_porters_writes() {
    let store = Store::open(&scratch("skip-kept")).unwrap();
    let path = store.dir().join(PAIRED_FILE);
    let (a, b) = (client(), client());
    write_private(
        &path,
        &v3_file(vec![
            v3_row("laptop", a, "client", &["vulpine/ws/1"]),
            newer_row("tablet", b),
        ]),
    );
    // The accept rule's write, an invitation redeemed and a revocation: each rewrites the file.
    store.touch(a, 99).unwrap();
    let token = store.mint("phone", 100).unwrap();
    store.redeem(&token, client(), 101).unwrap();
    assert!(store.revoke("laptop").unwrap().is_some());
    let text = fs::read_to_string(&path).unwrap();
    let file: serde_json::Value = serde_json::from_str(&text).unwrap();
    let rows = file["rows"].as_array().unwrap();
    assert_eq!(file["version"], 3);
    assert_eq!(rows.len(), 2);
    let kept = rows.iter().find(|row| row["label"] == "tablet").unwrap();
    assert_eq!(*kept, newer_row("tablet", b));
    assert_eq!(mode(&path), 0o600);
    assert_eq!(store.skipped().unwrap(), ["tablet"]);
}

#[test]
fn a_skipped_rows_label_and_key_are_still_taken_and_it_can_be_revoked() {
    let store = Store::open(&scratch("skip-taken")).unwrap();
    let path = store.dir().join(PAIRED_FILE);
    let (a, b) = (client(), client());
    let good = v3_row("laptop", a, "client", &["vulpine/ws/1"]);
    write_private(&path, &v3_file(vec![good.clone(), newer_row("tablet", b)]));
    assert!(matches!(
        store.mint("tablet", 100),
        Err(StoreError::LabelTaken)
    ));
    let token = store.mint("second", 100).unwrap();
    assert_eq!(store.redeem(&token, b, 101), Err(Refusal::AlreadyPaired));
    // A label or a key named twice is still the whole file, whichever row holds it.
    for twin in [newer_row("laptop", b), newer_row("tablet", a)] {
        write_private(&path, &v3_file(vec![good.clone(), twin]));
        assert!(matches!(store.row_of(a), Err(StoreError::Corrupt(_))));
    }
    write_private(&path, &v3_file(vec![good, newer_row("tablet", b)]));
    assert_eq!(store.revoke("tablet").unwrap(), Some(peer_id(b)));
    assert!(store.skipped().unwrap().is_empty());
    assert_eq!(store.paired().unwrap().len(), 1);
    // The rollback to version 1 has nowhere to keep a skipped row: it is dropped and counted.
    write_private(
        &path,
        &v3_file(vec![
            v3_row("laptop", a, "client", &["vulpine/ws/1"]),
            newer_row("tablet", b),
        ]),
    );
    assert_eq!(store.downgrade().unwrap().dropped.len(), 1);
    assert!(store.skipped().unwrap().is_empty());
    assert!(store.row_of(a).unwrap().is_some());
}

#[test]
fn only_a_row_with_a_label_and_a_key_is_skipped_and_never_admitted() {
    let store = Store::open(&scratch("skip-which")).unwrap();
    let path = store.dir().join(PAIRED_FILE);
    let (a, b) = (client(), client());
    let good = v3_row("laptop", a, "client", &["vulpine/ws/1"]);
    let mut field = v3_row("tablet", b, "client", &["vulpine/ws/1"]);
    field["tomorrow"] = serde_json::json!(true);
    // Whatever makes a row unreadable here, it is skipped and its key is not admitted: a word, a field or a role
    // this porter does not know, or grants its role does not hold.
    for odd in [
        newer_row("tablet", b),
        field,
        v3_row("tablet", b, "steward", &["vulpine/ws/1"]),
        v3_row("tablet", b, "brain", &["vulpine/brain/1", "vulpine/tcp/1"]),
    ] {
        write_private(&path, &v3_file(vec![good.clone(), odd]));
        assert!(store.row_of(a).unwrap().is_some());
        assert!(store.row_of(b).unwrap().is_none());
        assert_eq!(store.skipped().unwrap(), ["tablet"]);
    }
    // A row with no label or no key to hold is not a row: the whole file, as before.
    let mut nameless = newer_row("tablet", b);
    nameless.as_object_mut().unwrap().remove("label");
    let mut keyless = newer_row("tablet", b);
    keyless.as_object_mut().unwrap().remove("endpoint_id");
    let loud = newer_row("tab\nlet", b);
    for bad in [nameless, keyless, loud, serde_json::json!("tablet")] {
        write_private(&path, &v3_file(vec![good.clone(), bad]));
        assert!(matches!(store.row_of(a), Err(StoreError::Corrupt(_))));
    }
    // A file of another version, or with a field beside its rows, is still the whole file.
    let other = serde_json::json!({"version": 4, "rows": [good.clone()]}).to_string();
    write_private(&path, &other);
    assert!(matches!(store.row_of(a), Err(StoreError::Corrupt(_))));
    let extra = serde_json::json!({"version": 3, "rows": [good], "more": 1}).to_string();
    write_private(&path, &extra);
    assert!(matches!(store.row_of(a), Err(StoreError::Corrupt(_))));
}

#[test]
fn an_invitation_carries_its_role_and_grants_to_the_redeeming_key() {
    let store = Store::open(&scratch("roles")).unwrap();
    let key = client();
    let token = store
        .mint_as("brain host", Role::Brain, Grants::for_role(Role::Brain), 1)
        .unwrap();
    redeem_attested(&store, &token, key, 2).unwrap();
    let row = store.row_of(key).unwrap().unwrap();
    assert_eq!(row.role, Role::Brain);
    assert!(!row.grants.allows_alpn(b"vulpine/ws/1"));
    let rows = store.paired_rows().unwrap();
    assert_eq!(rows[0].grants, ["brain"]);
    let json = serde_json::to_string(&rows).unwrap();
    assert!(json.contains("\"role\":\"brain\""), "{json}");
    assert!(!json.contains(&key.to_string()));
}

/// The custody test: a tcp grant, or a brain invitation, redeemed without an attestation is admitted. It must be
/// refused,
/// and a verified attestation must be stored with the row.
#[test]
fn a_sensitive_invitation_needs_a_verified_attestation() {
    let store = Store::open(&scratch("attest")).unwrap();
    let tcp = Grants::from_words(Role::Client, &["ws", "tcp:ssh"]).unwrap();
    let gateway = client();
    let hardware = SecretKey::generate();

    // No attestation: refused, and the invitation is spent.
    let token = store
        .mint_as("laptop", Role::Client, tcp.clone(), 1)
        .unwrap();
    let key = client();
    assert_eq!(
        store.redeem(&token, key, 2),
        Err(Refusal::AttestationNeeded)
    );
    assert!(store.row_of(key).unwrap().is_none());
    let brain = store
        .mint_as("brain", Role::Brain, Grants::for_role(Role::Brain), 1)
        .unwrap();
    assert_eq!(
        store.redeem(&brain, key, 2),
        Err(Refusal::AttestationNeeded)
    );

    // A signature over another pairing, or the new key signing itself: invalid.
    let policy = AttestPolicy::unpinned();
    let token = store
        .mint_as("laptop", Role::Client, tcp.clone(), 3)
        .unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    let other = crate::attest::statement(key, client(), &token);
    assert_eq!(
        store.redeem_with(
            &token,
            key,
            &said,
            Some(&signed_by(&hardware, &other)),
            &policy,
            4
        ),
        Err(Refusal::AttestationInvalid)
    );
    let token = store
        .mint_as("laptop", Role::Client, tcp.clone(), 5)
        .unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    let own = SecretKey::generate();
    let self_signed = signed_by(
        &own,
        &crate::attest::statement(own.public(), gateway, &token),
    );
    assert_eq!(
        store.redeem_with(&token, own.public(), &said, Some(&self_signed), &policy, 6),
        Err(Refusal::AttestationInvalid)
    );

    // A key outside `attest_keys`: not pinned.
    let pinned = AttestPolicy {
        keys: vec![SecretKey::generate().public().as_bytes().to_vec()],
        ..AttestPolicy::sensitive()
    };
    let token = store
        .mint_as("laptop", Role::Client, tcp.clone(), 7)
        .unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    assert_eq!(
        store.redeem_with(
            &token,
            key,
            &said,
            Some(&signed_by(&hardware, &said)),
            &pinned,
            8
        ),
        Err(Refusal::AttestationNotPinned)
    );

    // The device's pinned hardware signs this pairing: paired, attested, ssh granted.
    let token = store.mint_as("laptop", Role::Client, tcp, 9).unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    let signed = signed_by(&hardware, &said);
    let policy = AttestPolicy {
        keys: vec![hardware.public().as_bytes().to_vec()],
        ..AttestPolicy::sensitive()
    };
    assert_eq!(
        store
            .redeem_with(&token, key, &said, Some(&signed), &policy, 10)
            .unwrap(),
        "laptop"
    );
    let row = store.row_of(key).unwrap().unwrap();
    assert!(row.grants.allows_service(crate::Proto::Tcp, "ssh"));
    assert!(row.admissible(AttestMode::Sensitive));
    assert_eq!(row.custody(), "attested");
    let stored = row.attestation.unwrap();
    assert_eq!(stored.public_key, hex(hardware.public().as_bytes()));
    assert_eq!(stored.attested_at, 10);
}

/// With no `attest_keys` pinned, an attestation proves only that some second key signed, which a
/// stolen invitation's holder can make itself: refused, the invitation spent, no row. (A pinned key pairs: above.)
#[test]
fn a_sensitive_invitation_is_not_redeemed_on_an_unpinned_attestation() {
    let store = Store::open(&scratch("unpinned")).unwrap();
    let (thief, throwaway) = (SecretKey::generate().public(), SecretKey::generate());
    let signer = Grants::for_role(Role::AgentSigner);
    let token = store
        .mint_as("signer", Role::AgentSigner, signer, 1)
        .unwrap();
    let said = crate::attest::statement(thief, client(), &token);
    let signed = signed_by(&throwaway, &said);
    let redeem = |policy: &AttestPolicy, now| {
        store.redeem_with(&token, thief, &said, Some(&signed), policy, now)
    };
    assert_eq!(
        redeem(&AttestPolicy::sensitive(), 2),
        Err(Refusal::AttestationNotPinned)
    );
    assert!(store.row_of(thief).unwrap().is_none());
    assert_eq!(
        redeem(&AttestPolicy::unpinned(), 3),
        Err(Refusal::Unknown),
        "spent"
    );
}

/// A forwarder carries other devices' sessions, so its row is sensitive, as an ssh row is.
#[test]
fn a_forwarder_row_is_paired_only_with_an_attestation() {
    let store = Store::open(&scratch("hop")).unwrap();
    let hop = Grants::from_words(Role::Client, &["ws", "hop:phone"]).unwrap();
    // Attestation off: not minted; and one minted while it was on is not redeemed after it was turned off.
    assert!(matches!(
        store.mint_with("mac", Role::Client, hop.clone(), AttestMode::Off, 1),
        Err(StoreError::Grant(GrantError::NeedsAttestation))
    ));
    let token = store.mint_as("mac", Role::Client, hop.clone(), 1).unwrap();
    assert_eq!(
        store.redeem_with(&token, client(), &[], None, &AttestPolicy::off(), 2),
        Err(Refusal::AttestationNeeded)
    );
    // Attestation on, none offered: refused.
    let policy = AttestPolicy::unpinned();
    let gateway = SecretKey::generate().public();
    let key = client();
    let token = store.mint_as("mac", Role::Client, hop.clone(), 3).unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    assert_eq!(
        store.redeem_with(&token, key, &said, None, &policy, 4),
        Err(Refusal::AttestationNeeded)
    );
    // The device's hardware signs the pairing: a forwarder for the one label it names.
    let hardware = SecretKey::generate();
    let token = store.mint_as("mac", Role::Client, hop, 5).unwrap();
    let said = crate::attest::statement(key, gateway, &token);
    let signed = signed_by(&hardware, &said);
    assert_eq!(
        store
            .redeem_with(&token, key, &said, Some(&signed), &policy, 6)
            .unwrap(),
        "mac"
    );
    let row = store.row_of(key).unwrap().unwrap();
    assert!(row.admissible(AttestMode::Sensitive));
    assert!(row.grants.carries("phone") && !row.grants.carries("tablet"));
    let listed = store.paired_rows().unwrap();
    assert_eq!(listed[0].grants, ["ws", "hop:phone"]);
}

#[test]
fn with_attestation_off_no_tcp_grant_is_minted_or_redeemed() {
    let store = Store::open(&scratch("custody")).unwrap();
    let tcp = Grants::from_words(Role::Client, &["tcp:ssh"]).unwrap();
    let err = store
        .mint_with("laptop", Role::Client, tcp.clone(), AttestMode::Off, 1)
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::Grant(GrantError::NeedsAttestation)
    ));
    assert!(err
        .to_string()
        .starts_with("ssh grants need an attested device"));
    // Minted while attestation was on, redeemed after it was turned off: still refused.
    let token = store.mint_as("laptop", Role::Client, tcp, 1).unwrap();
    assert_eq!(
        store.redeem_with(&token, client(), &[], None, &AttestPolicy::off(), 2),
        Err(Refusal::AttestationNeeded)
    );
    let wide = Grants::for_role(Role::Client);
    assert!(matches!(
        store.mint_as("brain", Role::Brain, wide, 1),
        Err(StoreError::Grant(GrantError::OutsideRole))
    ));
}

#[test]
fn an_s3_invitation_redeems_as_a_new_client_without_tcp() {
    let store = Store::open(&scratch("v1inv")).unwrap();
    let token = Token::generate();
    let file = serde_json::json!({"version": 1, "invitations": [
        {"label": "phone", "token_hash": token.hash_hex(), "expires_at": 100}]});
    write_private(&store.dir().join(INVITATIONS_FILE), &file.to_string());
    let key = client();
    assert_eq!(store.redeem(&token, key, 50).unwrap(), "phone");
    let row = store.row_of(key).unwrap().unwrap();
    assert_eq!(row.grants, Grants::for_role(Role::Client));
    assert!(!row.grants.opens_tcp());
}

#[test]
fn downgrade_writes_version_1_with_client_rows_only() {
    let store = Store::open(&scratch("down")).unwrap();
    let laptop = client();
    let token = store.mint("laptop", 1).unwrap();
    store.redeem(&token, laptop, 2).unwrap();
    let token = store
        .mint_as(
            "signer",
            Role::AgentSigner,
            Grants::for_role(Role::AgentSigner),
            3,
        )
        .unwrap();
    redeem_attested(&store, &token, client(), 4).unwrap();
    assert_eq!(store.downgrade().unwrap().dropped.len(), 1);
    let text = fs::read_to_string(store.dir().join(PAIRED_FILE)).unwrap();
    let s3: S3PairedFile = serde_json::from_str(&text).unwrap();
    assert_eq!(s3.version, 1);
    assert_eq!(s3.paired.len(), 1);
    assert_eq!(s3.paired[0].label, "laptop");
    assert_eq!(mode(&store.dir().join(PAIRED_FILE)), 0o600);
    // And it reads back here as a v1 client with today's grants.
    assert_eq!(
        store.row_of(laptop).unwrap().unwrap().grants,
        Grants::legacy_client()
    );
}

// ---- passkey rows
// ----------------------------------------------------------------------------------------------------

fn passkey_block(seed: u8) -> PairBlock {
    let mut point = [seed; reach_core::passkey::POINT_BYTES];
    point[0] = 4;
    PairBlock {
        point,
        credential_id: vec![seed; 16],
    }
}

fn door_site() -> Site {
    Site::of_page("https://door.example.com/door.html").unwrap()
}

#[test]
fn a_passkey_invitation_makes_a_passkey_row_and_nothing_else_redeems_it() {
    let store = Store::open(&scratch("passkey")).unwrap();
    let site = door_site();

    // An invitation minted for a passkey is not redeemed by a key, and is spent by the try.
    let token = store.mint_passkey("browser", &site, true, 1).unwrap();
    assert_eq!(
        store.redeem(&token, client(), 2),
        Err(Refusal::PasskeyNeeded)
    );
    assert_eq!(
        store.redeem_passkey(&token, &passkey_block(7), 2),
        Err(Refusal::Unknown)
    );
    // An ordinary invitation takes no passkey, and is spent by the try. Its file never names one.
    let plain = store.mint("laptop", 1).unwrap();
    let kept = fs::read_to_string(store.dir().join(INVITATIONS_FILE)).unwrap();
    assert!(!kept.contains("passkey"), "{kept}");
    assert_eq!(
        store.redeem_passkey(&plain, &passkey_block(7), 2),
        Err(Refusal::PasskeyOff)
    );
    assert!(store.paired().unwrap().is_empty());

    let token = store.mint_passkey("browser", &site, true, 1).unwrap();
    assert_eq!(
        store.redeem_passkey(&token, &passkey_block(7), 5),
        Ok("browser".to_string())
    );
    let id = reach_core::passkey::peer_of(&passkey_block(7).point);
    let row = store.row_of_peer(&id).unwrap().expect("the row, by its id");
    assert_eq!(row.endpoint_id, id.to_string());
    assert_eq!(row.role, Role::Client);
    assert_eq!(row.grants, Grants::for_role(Role::Client));
    assert!(row.attestation.is_none());
    let passkey = row.passkey.expect("the passkey block");
    assert_eq!(
        (
            passkey.rp_id.as_str(),
            passkey.origin.as_str(),
            passkey.verify
        ),
        ("door.example.com", "https://door.example.com", true)
    );
    assert_eq!(passkey.rule().unwrap().point, passkey_block(7).point);

    // One row per passkey and one passkey per label.
    let again = store.mint_passkey("other", &site, false, 1).unwrap();
    assert_eq!(
        store.redeem_passkey(&again, &passkey_block(7), 5),
        Err(Refusal::AlreadyPaired)
    );
    assert!(matches!(
        store.mint_passkey("browser", &site, false, 1),
        Err(StoreError::LabelTaken)
    ));

    // The public read says it is a passkey and names no key.
    let rows = store.paired_rows().unwrap();
    assert!(rows[0].passkey);
    let json = serde_json::to_string(&rows).unwrap();
    assert!(json.contains("\"passkey\":true"), "{json}");
    assert!(!json.contains(&id.to_string()), "{json}");

    store.touch_peer(&id, 9).unwrap();
    assert_eq!(store.row_of_peer(&id).unwrap().unwrap().last_seen, 9);
    assert_eq!(store.revoke("browser").unwrap(), Some(id));
    assert!(store.row_of_peer(&id).unwrap().is_none());
}

/// A passkey row's id is a hash. About half of all 32-byte values are also Ed25519 public keys, so a read by
/// carrier key must never return such a row whatever its bytes are.
#[test]
fn a_passkey_row_is_never_read_by_a_carrier_key() {
    let store = Store::open(&scratch("passkey-carrier")).unwrap();
    let site = door_site();
    let mut checked = 0;
    for seed in 1..=24u8 {
        let block = passkey_block(seed);
        let label = format!("browser {seed}");
        let token = store.mint_passkey(&label, &site, false, 1).unwrap();
        store.redeem_passkey(&token, &block, 2).unwrap();
        let id = reach_core::passkey::peer_of(&block.point);
        let Some(as_carrier) = crate::session::endpoint_id(&id) else {
            continue;
        };
        checked += 1;
        assert!(store.row_of_peer(&id).unwrap().is_some());
        assert!(store.row_of(as_carrier).unwrap().is_none(), "seed {seed}");
        assert_eq!(store.label_of(as_carrier).unwrap(), None);
    }
    assert!(
        checked >= 3,
        "only {checked} of 24 ids were also carrier keys"
    );
    // And the relay is never asked to carry one: the allow list holds the gateway alone.
    let wanted = crate::allowlist::wanted(&store, &"ab".repeat(32)).unwrap();
    assert_eq!(wanted.len(), 1); // The rollback to an old helper's file drops every one of them: there they would read as carrier keys.
    assert_eq!(store.downgrade().unwrap().dropped.len(), 24);
    assert!(store.paired().unwrap().is_empty());
}

#[test]
fn a_passkey_is_taken_through_a_door_and_never_on_a_carrier() {
    let store = Store::open(&scratch("passkey-door")).unwrap();
    let policy = AttestPolicy::unpinned();
    let (opener, gateway) = (client(), client());
    let reply = |bytes: &[u8], door: bool| {
        crate::helper::pair_reply(&store, &policy, opener, gateway, bytes, door)
    };
    let token = store
        .mint_passkey("browser", &door_site(), false, now_secs())
        .unwrap();
    let mut message = token.0.to_vec();
    message.extend_from_slice(&passkey_block(5).encode().unwrap());

    assert_eq!(reply(&message, false).as_deref(), Some("no passkey-off\n"));
    let mut cut = message.clone();
    cut.truncate(message.len() - 1);
    assert_eq!(reply(&cut, true).as_deref(), Some("no passkey-invalid\n"));
    // Neither refusal read the invitation, so it is still good.
    assert_eq!(reply(&message, true).as_deref(), Some("ok browser\n"));
    // The key that carried the message is not paired; the passkey is.
    assert!(store.row_of(opener).unwrap().is_none());
    let rows = store.paired().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].passkey.is_some());
    // The token alone, for a passkey invitation.
    let token = store
        .mint_passkey("second", &door_site(), false, now_secs())
        .unwrap();
    assert_eq!(
        reply(&token.0, true).as_deref(),
        Some("no passkey-needed\n")
    );
}

#[test]
fn invitation_pins_relay_url_scheme() {
    let id = SecretKey::generate().public();
    let token = "ab".repeat(32);
    for good in [
        "https://relay.example",
        "http://127.0.0.1:9",
        "http://[::1]:9",
        "http://localhost:9",
    ] {
        for raw in [
            format!("vulpine-reach:1:{token}:{id}:{good}"),
            format!("vulpine-reach:2:{token}:{id}:192.0.2.4-7843:{good}"),
        ] {
            assert!(raw.parse::<Invitation>().is_ok(), "{raw}");
        }
    }
    for bad in [
        "http://relay.example",
        "ws://relay.example",
        "wss://relay.example",
        "ftp://relay.example",
        "http://localhost.example:9",
    ] {
        for raw in [
            format!("vulpine-reach:1:{token}:{id}:{bad}"),
            format!("vulpine-reach:2:{token}:{id}:192.0.2.4-7843:{bad}"),
        ] {
            assert!(raw.parse::<Invitation>().is_err(), "{raw}");
        }
    }
}
