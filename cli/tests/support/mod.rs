//! Test support shared by the integration tests: a software stand-in for a device's hardware attestation key.
//! It lives only here, under `tests/`: the library offers no software attester.

use iroh::SecretKey;
use reach_helper::attest::{AttestKind, AttestPolicy, Attester, Signed};

/// Signs the pairing statement with an in-memory Ed25519 key, as a YubiKey PIV Ed25519 slot would.
pub struct SoftAttester(pub SecretKey);

impl SoftAttester {
    /// A fresh random key (the CLI fixtures pair with [`SoftAttester::pinned`] alone).
    #[allow(dead_code)]
    pub fn new() -> Self {
        SoftAttester(SecretKey::generate())
    }

    /// The one attesting key a test gateway pins, as an operator pins a YubiKey's: every admit holds a
    /// stored row to the pins, so a fixture that pairs a sensitive row serves under these pins.
    #[allow(dead_code)]
    pub fn pinned() -> Self {
        SoftAttester(SecretKey::from_bytes(&[0x5A; 32]))
    }

    /// `[reach] attest_keys`' value for this key.
    #[allow(dead_code)]
    pub fn pin_hex(&self) -> String {
        reach_core::hex::hex(self.0.public().as_bytes())
    }

    /// The sensitive policy that pins this key alone.
    #[allow(dead_code)]
    pub fn policy(&self) -> AttestPolicy {
        AttestPolicy {
            keys: vec![self.0.public().as_bytes().to_vec()],
            ..AttestPolicy::sensitive()
        }
    }
}

impl Attester for SoftAttester {
    fn attest(&self, statement: &[u8]) -> Result<Signed, String> {
        Ok(Signed {
            kind: AttestKind::Ed25519,
            public_key: self.0.public().as_bytes().to_vec(),
            signature: self.0.sign(statement).to_bytes().to_vec(),
        })
    }
}
