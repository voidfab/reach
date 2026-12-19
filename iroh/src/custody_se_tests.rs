//! The `se` sealer's proof against a fake Secure Enclave behind [`Enclave`], and the Swift helper's
//! process seam against stand-in scripts (absolute paths in the test's own folder, never a bare name on PATH). No
//! Secure Enclave is touched.
//!
//! ring keeps no static P-256 private key, so the fake enclave's private key is one-shot: each fake answers ONE ECDH
//! (the seal side's ECDH runs on the host against the enclave's public key, so a seal then one unseal is exactly one).

use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::rc::Rc;

use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::rand::SystemRandom;

use super::*;
use crate::custody::Sealer;
use crate::pairing::tests::scratch;
use crate::pairing::Store;

/// A fake Secure Enclave: one P-256 key, made on `create` (or at birth with [`FakeEnclave::with_key`]).
pub(crate) struct FakeEnclave {
    key: RefCell<Option<EphemeralPrivateKey>>,
    public: RefCell<Option<Vec<u8>>>,
    /// False: this Mac has no Secure Enclave.
    available: Cell<bool>,
    created: Cell<u32>,
    agreed: Cell<u32>,
}

impl FakeEnclave {
    pub(crate) fn new() -> Rc<Self> {
        Rc::new(FakeEnclave {
            key: RefCell::new(None),
            public: RefCell::new(None),
            available: Cell::new(true),
            created: Cell::new(0),
            agreed: Cell::new(0),
        })
    }

    /// An enclave that already holds a key (another Mac's, or one made before).
    pub(crate) fn with_key() -> Rc<Self> {
        let fake = Self::new();
        fake.make();
        fake
    }

    fn make(&self) -> Vec<u8> {
        let key = EphemeralPrivateKey::generate(&ECDH_P256, &SystemRandom::new()).unwrap();
        let public = key.compute_public_key().unwrap().as_ref().to_vec();
        *self.key.borrow_mut() = Some(key);
        *self.public.borrow_mut() = Some(public.clone());
        public
    }

    /// The handle deleted: the enclave holds nothing for this store.
    pub(crate) fn forget(&self) {
        *self.key.borrow_mut() = None;
        *self.public.borrow_mut() = None;
    }

    /// False: this Mac has no Secure Enclave.
    pub(crate) fn set_available(&self, on: bool) {
        self.available.set(on);
    }

    pub(crate) fn created(&self) -> u32 {
        self.created.get()
    }

    pub(crate) fn agreements(&self) -> u32 {
        self.agreed.get()
    }

    /// The sealer over this fake.
    pub(crate) fn sealer(self: &Rc<Self>) -> SecureEnclave {
        SecureEnclave::with_enclave(Box::new(Shared(Rc::clone(self))))
    }
}

/// The fake behind the trait, the test keeping its own handle to it.
pub(crate) struct Shared(pub(crate) Rc<FakeEnclave>);

impl Enclave for Shared {
    fn public_key(&self) -> Result<Option<Vec<u8>>, CustodyError> {
        if !self.0.available.get() {
            return Err(CustodyError::Unavailable(NO_ENCLAVE));
        }
        Ok(self.0.public.borrow().clone())
    }

    fn create(&self) -> Result<Vec<u8>, CustodyError> {
        if !self.0.available.get() {
            return Err(CustodyError::Unavailable(NO_ENCLAVE));
        }
        assert!(
            self.0.public.borrow().is_none(),
            "create is asked only when there is no key"
        );
        self.0.created.set(self.0.created.get() + 1);
        Ok(self.0.make())
    }

    fn agree(&self, peer: &[u8]) -> Result<Secret, CustodyError> {
        self.0.agreed.set(self.0.agreed.get() + 1);
        let key = self
            .0
            .key
            .borrow_mut()
            .take()
            .ok_or_else(|| CustodyError::Absent("the fake enclave holds no key".to_string()))?;
        let peer = UnparsedPublicKey::new(&ECDH_P256, peer);
        agree_ephemeral(key, &peer, |shared| Zeroizing::new(shared.to_vec()))
            .map_err(|_| CustodyError::Absent("the fake agreement failed".to_string()))
    }
}

#[test]
fn the_first_seal_makes_the_enclave_key_and_a_second_reuses_it() {
    let store = Store::open(&scratch("se-create")).unwrap();
    let enclave = FakeEnclave::new();
    let sealer = enclave.sealer();
    store.seal_fresh(&sealer).unwrap();
    assert_eq!(enclave.created(), 1, "no key yet: create");
    store.seal_fresh(&sealer).unwrap();
    assert_eq!(enclave.created(), 1, "a key there: reused, never replaced");
    assert_eq!(enclave.agreements(), 0, "sealing runs the ECDH on the host");
}

#[test]
fn the_enclave_key_gone_is_absent_and_no_enclave_is_unavailable() {
    let store = Store::open(&scratch("se-gone")).unwrap();
    let enclave = FakeEnclave::new();
    store.seal_fresh(&enclave.sealer()).unwrap();
    enclave.forget();
    match store.unseal(&enclave.sealer()) {
        Err(CustodyError::Absent(why)) => assert!(why.contains("enclave key is gone"), "{why}"),
        other => panic!("expected absent, got {:?}", other.map(|k| k.public())),
    }
    assert_eq!(enclave.agreements(), 0);

    let none = FakeEnclave::new();
    none.available.set(false);
    assert!(matches!(
        none.sealer().enroll(),
        Err(CustodyError::Unavailable(_))
    ));
}

#[test]
fn a_malformed_reference_is_refused_before_the_enclave_is_asked() {
    let enclave = FakeEnclave::with_key();
    let sealer = enclave.sealer();
    for reference in [
        Vec::new(),
        vec![REFERENCE_FORMAT; 1 + FINGERPRINT_LEN + POINT_LEN],
        vec![2u8; 1 + FINGERPRINT_LEN + POINT_LEN],
    ] {
        assert!(matches!(
            sealer.recover(&reference),
            Err(CustodyError::Store(_))
        ));
    }
    assert_eq!(enclave.agreements(), 0);
}

#[test]
fn doctor_reads_whether_the_enclave_key_matches_without_an_agreement() {
    let store = Store::open(&scratch("se-match")).unwrap();
    let enclave = FakeEnclave::new();
    store.seal_fresh(&enclave.sealer()).unwrap();
    let (word, reference) = store.sealed_reference().unwrap().unwrap();
    assert_eq!(word, "se");
    assert_eq!(enclave.sealer().matches(&reference).unwrap(), Some(true));
    assert_eq!(
        FakeEnclave::with_key()
            .sealer()
            .matches(&reference)
            .unwrap(),
        Some(false)
    );
    assert_eq!(enclave.sealer().matches(&[1, 2, 3]).unwrap(), None);
    assert_eq!(enclave.agreements(), 0);
}

// ---- the Swift helper's process seam, against stand-in scripts ------------------------------------------------------

/// A stand-in `vulpine-enclave`: `body` is the shell run for every call (`$1 $2` are `--key HANDLE`, `$3` the verb).
fn stand_in(dir: &Path, body: &str) -> PathBuf {
    let path = std::env::current_dir().unwrap().join(dir).join(HELPER_NAME);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}

const POINT_HEX: &str = "04\
0101010101010101010101010101010101010101010101010101010101010101\
0202020202020202020202020202020202020202020202020202020202020202";

#[test]
fn the_helper_missing_reads_absent_with_the_enclave_named() {
    let dir = scratch("se-missing");
    let helper = EnclaveHelper::new(dir.join("no-such-helper"), dir.join(HANDLE_FILE));
    match helper.public_key() {
        Err(CustodyError::Absent(why)) => {
            assert!(why.contains("Secure Enclave helper"), "{why}");
            assert!(why.contains("not installed"), "{why}");
        }
        other => panic!("expected absent, got {other:?}"),
    }
}

#[test]
fn the_helper_is_asked_with_its_handle_and_its_answers_are_read() {
    let dir = scratch("se-helper");
    let log = std::env::current_dir().unwrap().join(&dir).join("calls");
    let tool = stand_in(
        &dir,
        &format!(
            "echo \"$1 $2 $3\" >> '{log}'\n\
             case \"$3\" in\n\
             public) printf '{{\"ok\":true,\"public\":\"{POINT_HEX}\"}}\\n' ;;\n\
             agree) read peer; echo \"peer $peer\" >> '{log}'; \
             printf '{{\"ok\":true,\"shared\":\"%s\"}}\\n' {shared} ;;\n\
             *) printf '{{\"ok\":false,\"error\":\"usage\"}}\\n'; exit 2 ;;\n\
             esac",
            log = log.display(),
            shared = "ab".repeat(32),
        ),
    );
    let handle = dir.join(HANDLE_FILE);
    let helper = EnclaveHelper::new(tool, handle.clone());
    assert_eq!(
        helper.public_key().unwrap(),
        Some(unhex(POINT_HEX).unwrap())
    );
    let peer = unhex(POINT_HEX).unwrap();
    assert_eq!(helper.agree(&peer).unwrap().as_slice(), &[0xab; 32]);
    let calls = fs::read_to_string(&log).unwrap();
    assert!(
        calls.contains(&format!("--key {} public", handle.display())),
        "{calls}"
    );
    assert!(
        calls.contains(&format!("peer {POINT_HEX}")),
        "the peer on stdin: {calls}"
    );
    // An unknown verb's refusal is read as absent, naming only the helper's error word.
    match helper.create() {
        Err(CustodyError::Absent(why)) => assert!(why.ends_with("(usage)"), "{why}"),
        other => panic!("expected absent, got {other:?}"),
    }
}

#[test]
fn the_helper_without_a_key_or_an_enclave_says_so() {
    let dir = scratch("se-nokey");
    let tool = stand_in(
        &dir,
        "printf '{\"ok\":false,\"error\":\"no-key\",\"message\":\"no enclave key here\"}\\n'; exit 1",
    );
    let helper = EnclaveHelper::new(tool, dir.join(HANDLE_FILE));
    assert_eq!(helper.public_key().unwrap(), None, "no key yet");
    match helper.agree(&unhex(POINT_HEX).unwrap()) {
        Err(CustodyError::Absent(why)) => assert!(why.contains("enclave key is gone"), "{why}"),
        other => panic!("expected absent, got {other:?}"),
    }

    let dir = scratch("se-noenclave");
    let tool = stand_in(
        &dir,
        "printf '{\"ok\":false,\"error\":\"no-enclave\",\"message\":\"this Mac has no Secure Enclave\"}\\n'; exit 69",
    );
    let helper = EnclaveHelper::new(tool, dir.join(HANDLE_FILE));
    match helper.public_key() {
        Err(CustodyError::Unavailable(why)) => assert!(why.contains("no Secure Enclave"), "{why}"),
        other => panic!("expected unavailable, got {other:?}"),
    }
    // A short or malformed agreement is never used as a secret.
    let dir = scratch("se-short");
    let tool = stand_in(&dir, "printf '{\"ok\":true,\"shared\":\"abcd\"}\\n'");
    let helper = EnclaveHelper::new(tool, dir.join(HANDLE_FILE));
    assert!(matches!(
        helper.agree(&unhex(POINT_HEX).unwrap()),
        Err(CustodyError::Absent(_))
    ));
}

#[test]
fn the_enclave_doctor_reads_plain_lines_and_runs_no_agreement() {
    let store = Store::open(&scratch("se-doctor")).unwrap();
    let enclave = FakeEnclave::new();
    let fresh = doctor(&enclave.sealer(), None);
    assert!(fresh.ok, "no key and nothing sealed: {:?}", fresh.lines);
    assert!(fresh.lines[0].contains("no key yet"), "{:?}", fresh.lines);

    store.seal_fresh(&enclave.sealer()).unwrap();
    let (_, reference) = store.sealed_reference().unwrap().unwrap();
    let report = doctor(&enclave.sealer(), Some(&reference));
    assert!(report.ok, "{:?}", report.lines);
    assert!(report
        .lines
        .iter()
        .any(|l| l.contains("the one the sealed key needs")));

    let other = doctor(&FakeEnclave::with_key().sealer(), Some(&reference));
    assert!(!other.ok);
    assert!(
        other.lines.iter().any(|l| l.contains("is not the one")),
        "{:?}",
        other.lines
    );

    enclave.forget();
    assert!(
        !doctor(&enclave.sealer(), Some(&reference)).ok,
        "sealed, and the key gone"
    );
    let none = FakeEnclave::new();
    none.set_available(false);
    let report = doctor(&none.sealer(), None);
    assert!(!report.ok);
    assert_eq!(
        report.lines,
        vec!["enclave: this Mac has no Secure Enclave".to_string()]
    );
    assert_eq!(
        enclave.agreements(),
        0,
        "the doctor never asks for an agreement"
    );
}
