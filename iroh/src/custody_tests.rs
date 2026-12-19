use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;

use ring::hmac;

use super::*;
use crate::custody_se::tests::FakeEnclave;
use crate::pairing::tests::scratch;

/// The `fake` sealer (compiled only in these tests): HMAC-SHA256 under an in-memory secret, answering only while
/// `present` (the YubiKey plugged in).
struct Fake {
    secret: [u8; 32],
    present: Cell<bool>,
}

impl Fake {
    fn new(byte: u8) -> Self {
        Fake {
            secret: [byte; 32],
            present: Cell::new(true),
        }
    }
}

impl Sealer for Fake {
    fn word(&self) -> &'static str {
        "fake"
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let challenge = random::<CHALLENGE_LEN>()?.to_vec();
        let secret = self.recover(&challenge)?;
        Ok((challenge, secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        if !self.present.get() {
            return Err(CustodyError::Absent("the fake is unplugged".to_string()));
        }
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.secret);
        Ok(Zeroizing::new(
            hmac::sign(&key, reference).as_ref().to_vec(),
        ))
    }
}

fn mode(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[test]
fn sealing_rotates_and_unsealing_needs_the_same_hardware() {
    let store = Store::open(&scratch("seal")).unwrap();
    let plain = store.secret_key().unwrap();
    let fake = Fake::new(7);
    let sealed = store.seal_fresh(&fake).unwrap();
    assert_ne!(
        sealed.endpoint_id,
        plain.public(),
        "a fresh key, never the plain one"
    );
    let aside = sealed.moved_aside.expect("the plain key is moved aside");
    assert_eq!(mode(&aside), 0o600);
    assert!(!store.dir().join(SECRET_FILE).exists());
    assert_eq!(mode(&store.dir().join(SEALED_FILE)), 0o600);
    let id = fs::read_to_string(store.dir().join(ENDPOINT_ID_FILE)).unwrap();
    assert_eq!(id.trim(), sealed.endpoint_id.to_string());
    assert_eq!(store.sealed_public_id().unwrap(), sealed.endpoint_id);

    // The envelope never holds the key in the clear.
    let key = store.unseal(&fake).unwrap();
    assert_eq!(key.public(), sealed.endpoint_id);
    let text = fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap();
    assert!(!text.contains(&hex(&key.to_bytes())));

    // A store whose key is sealed never makes a plain key beside it.
    assert!(matches!(store.secret_key(), Err(StoreError::Sealed)));
    assert!(!store.dir().join(SECRET_FILE).exists());

    // The kill switch: unplugged, nothing; another device, nothing.
    fake.present.set(false);
    assert!(matches!(store.unseal(&fake), Err(CustodyError::Absent(_))));
    assert!(matches!(
        store.unseal(&Fake::new(8)),
        Err(CustodyError::WrongKey)
    ));
}

#[test]
fn a_plain_key_beside_the_envelope_or_no_envelope_is_refused() {
    let store = Store::open(&scratch("beside")).unwrap();
    let fake = Fake::new(1);
    assert!(matches!(store.unseal(&fake), Err(CustodyError::NotSealed)));
    store.seal_fresh(&fake).unwrap();
    // The rollback lever makes a plain key on purpose; serving sealed then refuses it.
    store.file_key().unwrap();
    assert!(matches!(
        store.unseal(&fake),
        Err(CustodyError::PlainBeside)
    ));
}

/// Under file custody a sealed key with no plain file beside it is refused, never replaced by a
/// fresh one (a stale config after `migrate --to` used to change the host's identity); a fresh store still gets its
/// first key, and the brain's refusal names its own setting.
#[test]
fn file_custody_never_mints_a_new_key_over_a_sealed_one() {
    let store = Store::open(&scratch("stale-file")).unwrap();
    let first = store.file_custody_key("key_custody").unwrap();
    let fake = Fake::new(4);
    store.migrate_to_sealed(None, &fake).unwrap();
    let err = store.file_custody_key("key_custody").unwrap_err();
    assert!(
        matches!(&err, CustodyError::SealedUnderFile { sealer, .. } if sealer == "fake"),
        "{err}"
    );
    let words = err.to_string();
    assert!(
        words.contains("key_custody = \"sealed\"") && words.contains("sealer = \"fake\""),
        "{words}"
    );
    assert!(
        !store.dir().join(SECRET_FILE).exists(),
        "no fresh plain key"
    );
    assert_eq!(store.sealed_public_id().unwrap(), first.public());
    let err = crate::brain::brain_key(&store, KeyCustody::File, &fake).unwrap_err();
    assert!(
        err.to_string().contains("brain_key_custody = \"sealed\""),
        "{err}"
    );
    assert!(!store.dir().join(SECRET_FILE).exists());
}

#[test]
fn a_tampered_envelope_opens_nothing() {
    let store = Store::open(&scratch("tamper")).unwrap();
    let fake = Fake::new(3);
    store.seal_fresh(&fake).unwrap();
    let path = store.dir().join(SEALED_FILE);
    let original: Envelope = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let other = SecretKey::generate().public().to_string();
    // Swapping the public id (what invite names) breaks the associated data.
    let mut swapped = original.clone();
    swapped.endpoint_id = other;
    store.write_json(SEALED_FILE, &swapped).unwrap();
    assert!(matches!(store.unseal(&fake), Err(CustodyError::WrongKey)));
    // Another sealer's word is refused before the hardware is asked.
    let mut renamed = original.clone();
    renamed.sealer = "yk-hmac".to_string();
    store.write_json(SEALED_FILE, &renamed).unwrap();
    assert!(matches!(store.unseal(&fake), Err(CustodyError::Absent(_))));
    store.write_json(SEALED_FILE, &original).unwrap();
    store.unseal(&fake).unwrap();
}

#[test]
fn yk_hmac_reads_absent_when_its_tool_is_missing() {
    let sealer = YkHmac::new(PathBuf::from("/nonexistent/ykman"));
    match sealer.enroll() {
        Err(CustodyError::Absent(why)) => assert!(why.contains("not installed"), "{why}"),
        other => panic!("expected absent, got {other:?}"),
    }
    let mut reference = vec![2u8];
    reference.extend_from_slice(&[0u8; 31]);
    assert!(matches!(
        sealer.recover(&reference),
        Err(CustodyError::Store(_))
    ));
}

/// The seam that refused until the Swift helper existed now seals and unseals, through a fake enclave
/// (no hardware in tests). A different enclave key refuses to unseal and is never asked for an agreement; a Mac with
/// no Secure Enclave still refuses plainly.
#[test]
fn the_secure_enclave_seals_and_unseals_through_its_helper() {
    let store = Store::open(&scratch("se")).unwrap();
    let enclave = FakeEnclave::new();
    let sealed = store.seal_fresh(&enclave.sealer()).unwrap();
    let (word, _) = store.sealed_reference().unwrap().unwrap();
    assert_eq!(word, "se");
    let key = store.unseal(&enclave.sealer()).unwrap();
    assert_eq!(key.public(), sealed.endpoint_id);
    assert_eq!(
        enclave.agreements(),
        1,
        "one ECDH in the enclave per unseal"
    );
    let text = fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap();
    assert!(!text.contains(&hex(&key.to_bytes())));

    let other = FakeEnclave::with_key();
    assert!(matches!(
        store.unseal(&other.sealer()),
        Err(CustodyError::WrongKey)
    ));
    assert_eq!(other.agreements(), 0, "another enclave is never asked");

    let none = FakeEnclave::new();
    none.set_available(false);
    assert!(matches!(
        none.sealer().enroll(),
        Err(CustodyError::Unavailable(_))
    ));
    assert_eq!(SealerKind::from_word("se"), Some(SealerKind::Se));
    assert_eq!(SealerKind::from_word("yk-piv"), Some(SealerKind::YkPiv));
    assert_eq!(SealerKind::from_word("yk-otp"), None);
}

fn files_holding(dir: &std::path::Path, needle: &str) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            fs::read_to_string(e.path())
                .map(|t| t.contains(needle))
                .unwrap_or(false)
        })
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

/// `migrate --to se` seals the key the store already serves, so its EndpointId stays and nothing
/// re-pairs; no plain copy of it is left in the folder.
#[test]
fn migrate_to_the_enclave_keeps_the_endpoint_id() {
    let store = Store::open(&scratch("migrate-se")).unwrap();
    let plain = store.secret_key().unwrap();
    let id = plain.public();
    let enclave = FakeEnclave::new();
    let migrated = store.migrate_to_sealed(None, &enclave.sealer()).unwrap();
    assert_eq!(migrated.endpoint_id, id, "the same key, not a fresh one");
    assert!(migrated.moved_aside.is_none());
    assert!(!store.dir().join(SECRET_FILE).exists());
    assert_eq!(
        files_holding(store.dir(), &hex(&plain.to_bytes())),
        Vec::<String>::new(),
        "no plain copy is left beside the envelope"
    );
    assert_eq!(mode(&store.dir().join(SEALED_FILE)), 0o600);
    let public = fs::read_to_string(store.dir().join(ENDPOINT_ID_FILE)).unwrap();
    assert_eq!(public.trim(), id.to_string());
    assert_eq!(store.sealed_public_id().unwrap(), id);
    assert_eq!(store.unseal(&enclave.sealer()).unwrap().public(), id);
    assert!(matches!(store.secret_key(), Err(StoreError::Sealed)));

    // Migrating again under the same sealer has nothing to do and changes nothing.
    let before = fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap();
    assert!(matches!(
        store.migrate_to_sealed(None, &enclave.sealer()),
        Err(CustodyError::Refused(_))
    ));
    assert_eq!(
        fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap(),
        before
    );
}

/// The way back: `migrate --to file` writes the same key as the owner-only file; the envelope is moved aside.
#[test]
fn migrate_back_to_a_file_keeps_the_endpoint_id() {
    let store = Store::open(&scratch("migrate-file")).unwrap();
    let id = store.secret_key().unwrap().public();
    let enclave = FakeEnclave::new();
    store.migrate_to_sealed(None, &enclave.sealer()).unwrap();
    let back = store.migrate_to_file(&enclave.sealer()).unwrap();
    assert_eq!(back.endpoint_id, id);
    assert!(!store.is_sealed());
    assert_eq!(mode(&store.dir().join(SECRET_FILE)), 0o600);
    assert_eq!(store.secret_key().unwrap().public(), id);
    let aside = back.moved_aside.expect("the envelope is moved aside");
    assert_eq!(mode(&aside), 0o600);
    // Not sealed now: nothing to migrate back.
    assert!(matches!(
        store.migrate_to_file(&enclave.sealer()),
        Err(CustodyError::Refused(_))
    ));
}

/// An envelope under another sealer (a YubiKey) moves to the enclave with its key; the wrong enclave or an absent
/// sealer changes nothing.
#[test]
fn migrate_between_sealers_keeps_the_key_and_refuses_cleanly() {
    let store = Store::open(&scratch("migrate-yk")).unwrap();
    assert!(matches!(
        store.migrate_to_sealed(None, &FakeEnclave::new().sealer()),
        Err(CustodyError::Refused(_))
    ));
    assert!(
        !store.dir().join(SEALED_FILE).exists(),
        "no key: nothing written"
    );

    let yk = Fake::new(5);
    let sealed = store.seal_fresh(&yk).unwrap();
    let before = fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap();
    yk.present.set(false);
    let enclave = FakeEnclave::new();
    assert!(matches!(
        store.migrate_to_sealed(Some(&yk), &enclave.sealer()),
        Err(CustodyError::Absent(_))
    ));
    assert_eq!(
        fs::read_to_string(store.dir().join(SEALED_FILE)).unwrap(),
        before,
        "the YubiKey absent: the envelope is untouched"
    );
    yk.present.set(true);
    let migrated = store
        .migrate_to_sealed(Some(&yk), &enclave.sealer())
        .unwrap();
    assert_eq!(migrated.endpoint_id, sealed.endpoint_id);
    let (word, _) = store.sealed_reference().unwrap().unwrap();
    assert_eq!(word, "se");

    // The way back with another Mac's enclave opens nothing and writes no plain file.
    let other = FakeEnclave::with_key();
    assert!(matches!(
        store.migrate_to_file(&other.sealer()),
        Err(CustodyError::WrongKey)
    ));
    assert!(!store.dir().join(SECRET_FILE).exists());
    assert_eq!(
        store.unseal(&enclave.sealer()).unwrap().public(),
        sealed.endpoint_id
    );
}

/// `custody doctor`'s first line says where the key lives, in plain words.
#[test]
fn the_doctor_says_where_the_key_lives_in_plain_words() {
    assert_eq!(
        key_words(KeyCustody::Sealed, Some("se")),
        "Reach key: sealed in this Mac's Secure Enclave"
    );
    assert_eq!(
        key_words(KeyCustody::Sealed, Some("yk-piv")),
        "Reach key: sealed on your YubiKey (its smart-card slot)"
    );
    assert_eq!(
        key_words(KeyCustody::File, Some("se")),
        "Reach key: kept in a file only your account on this Mac can read"
    );
    assert!(key_words(KeyCustody::Sealed, None).contains("not sealed yet"));
}
