//! Hardware attestation, as the paired list and the accept rule see it.
//!
//! At pairing, a hardware key the device holds signs one statement naming the new key, and the gateway side verifies
//! it before it writes the row. This module holds what a row stores and what the accept rule asks: the signature's
//! kind, the stored attestation, whether attestation is asked at all, and which rows are sensitive. The statement's
//! bytes and the signature check are behind the `attest` feature (off by default), so a crate that only reads rows
//! links no cryptography.

use serde::{Deserialize, Serialize};

use crate::roles::{Grants, Role};

#[cfg(feature = "attest")]
#[path = "attest_signed.rs"]
mod signed;
#[cfg(feature = "attest")]
pub use signed::{
    parse_keys, statement, Attester, Signed, ATTEST_DOMAIN, MAX_ATTESTATION, STATEMENT_LEN,
};

/// The signature algorithm an attestation uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AttestKind {
    /// Ed25519: a 32-byte public key, a 64-byte signature.
    Ed25519,
    /// ECDSA P-256 with SHA-256: a 65-byte uncompressed SEC1 public key, a DER signature.
    P256,
}

impl AttestKind {
    pub const ALL: [AttestKind; 2] = [AttestKind::Ed25519, AttestKind::P256];

    pub fn word(self) -> &'static str {
        match self {
            AttestKind::Ed25519 => "ed25519",
            AttestKind::P256 => "p256",
        }
    }

    pub fn from_word(word: &str) -> Option<AttestKind> {
        AttestKind::ALL.into_iter().find(|k| k.word() == word)
    }

    /// The kind's byte on the pairing stream.
    pub fn wire_byte(self) -> u8 {
        match self {
            AttestKind::Ed25519 => 1,
            AttestKind::P256 => 2,
        }
    }

    pub fn from_wire_byte(byte: u8) -> Option<AttestKind> {
        AttestKind::ALL.into_iter().find(|k| k.wire_byte() == byte)
    }

    /// True when a public key and a signature have this kind's lengths (and, for P-256, the uncompressed marker).
    pub fn shape_ok(self, public_key: &[u8], signature: &[u8]) -> bool {
        match self {
            AttestKind::Ed25519 => public_key.len() == 32 && signature.len() == 64,
            AttestKind::P256 => {
                public_key.len() == 65 && public_key[0] == 4 && (8..=72).contains(&signature.len())
            }
        }
    }
}

/// An attestation as a paired row stores it: kind, public key, signature (both hex), when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attestation {
    pub kind: AttestKind,
    pub public_key: String,
    pub signature: String,
    pub attested_at: u64,
}

/// Whether attestation is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AttestMode {
    /// The off switch: no attestation asked, and no new tcp grant.
    Off,
    /// Required for the brain and agent-signer roles and for any tcp grant.
    #[default]
    Sensitive,
}

impl AttestMode {
    pub fn from_word(word: &str) -> Option<AttestMode> {
        match word {
            "off" => Some(AttestMode::Off),
            "sensitive" => Some(AttestMode::Sensitive),
            _ => None,
        }
    }
}

/// The gateway side's attestation policy: the mode, and the public keys allowed to attest.
///
/// With no pinned keys, an attestation proves only that some second key signed the pairing, which
/// the holder of a stolen invitation can make itself. So a row that needs an attestation is refused while `keys` is
/// empty ([`AttestRefusal::NotPinned`]), unless the policy says `any_key` outright ([`AttestPolicy::unpinned`]).
///
/// The struct holds no cryptography, so the accept rule reads it without the `attest` feature: a stored row's
/// attesting key is held to today's pins at every admit ([`AttestPolicy::pins_stored`]). The redeem's
/// signature check, `AttestPolicy::check`, is behind the feature.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttestPolicy {
    pub mode: AttestMode,
    pub keys: Vec<Vec<u8>>,
    /// Accept an attestation by any key but the new key itself while `keys` is empty. Off by default; a test or a
    /// deployment that knowingly takes the weaker proof turns it on.
    pub any_key: bool,
}

impl AttestPolicy {
    /// Sensitive rows need an attestation by a pinned key; with no keys pinned they cannot pair.
    pub fn sensitive() -> Self {
        AttestPolicy::default()
    }

    /// Sensitive rows need an attestation, by any key but the new key itself (the rule before pinning).
    pub fn unpinned() -> Self {
        AttestPolicy {
            any_key: true,
            ..AttestPolicy::default()
        }
    }

    pub fn off() -> Self {
        AttestPolicy {
            mode: AttestMode::Off,
            keys: Vec::new(),
            any_key: false,
        }
    }

    /// True when a stored attestation's key is one of today's pinned keys, or, with nothing pinned, when
    /// the policy takes any key. The signature is not checked again: the token it was made over is spent.
    pub fn pins_stored(&self, stored: &Attestation) -> bool {
        if self.keys.is_empty() {
            return self.any_key;
        }
        crate::hex::unhex(&stored.public_key).is_some_and(|key| self.pins_key(&key))
    }

    /// True when `key` is one of today's pinned keys, or, with nothing pinned, when the policy takes any key.
    pub fn pins_key(&self, key: &[u8]) -> bool {
        if self.keys.is_empty() {
            return self.any_key;
        }
        self.keys.iter().any(|pinned| pinned == key)
    }
}

/// Why an offered (or missing) attestation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestRefusal {
    Needed,
    Invalid,
    NotPinned,
}

/// True for a row whose role or grants are sensitive: brain, agent-signer, any tcp grant, or the
/// grant to carry other devices' sessions or to relay a door.
pub fn needs_attestation(role: Role, grants: &Grants) -> bool {
    role != Role::Client || grants.opens_tcp() || grants.carries_any() || grants.relays_doors()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_round_trip_by_word_and_byte() {
        for kind in AttestKind::ALL {
            assert_eq!(AttestKind::from_word(kind.word()), Some(kind));
            assert_eq!(AttestKind::from_wire_byte(kind.wire_byte()), Some(kind));
        }
        assert_eq!(AttestKind::from_word("rsa"), None);
        assert_eq!(AttestKind::from_wire_byte(0), None);
    }

    #[test]
    fn a_kinds_shape_is_its_key_and_signature_lengths() {
        assert!(AttestKind::Ed25519.shape_ok(&[0; 32], &[0; 64]));
        assert!(!AttestKind::Ed25519.shape_ok(&[0; 33], &[0; 64]));
        let mut p256 = [0u8; 65];
        p256[0] = 4;
        assert!(AttestKind::P256.shape_ok(&p256, &[0; 70]));
        assert!(
            !AttestKind::P256.shape_ok(&[0; 65], &[0; 70]),
            "no uncompressed marker"
        );
        assert!(!AttestKind::P256.shape_ok(&p256, &[0; 73]));
    }

    #[test]
    fn brain_signer_and_tcp_rows_are_sensitive_and_a_plain_client_is_not() {
        assert!(!needs_attestation(
            Role::Client,
            &Grants::for_role(Role::Client)
        ));
        assert!(needs_attestation(Role::Client, &Grants::legacy_client()));
        // A forwarder carries other devices' sessions, so its row is sensitive.
        assert!(needs_attestation(
            Role::Client,
            &Grants::from_words(Role::Client, &["hop:phone"]).unwrap()
        ));
        // So is a relay's.
        assert!(needs_attestation(
            Role::Client,
            &Grants::from_words(Role::Client, &["door"]).unwrap()
        ));
        assert!(needs_attestation(
            Role::Brain,
            &Grants::for_role(Role::Brain)
        ));
        assert!(needs_attestation(
            Role::AgentSigner,
            &Grants::for_role(Role::AgentSigner)
        ));
    }

    #[test]
    fn the_mode_reads_its_two_words() {
        assert_eq!(AttestMode::from_word("off"), Some(AttestMode::Off));
        assert_eq!(
            AttestMode::from_word("sensitive"),
            Some(AttestMode::Sensitive)
        );
        assert_eq!(AttestMode::from_word("on"), None);
        assert_eq!(AttestMode::default(), AttestMode::Sensitive);
    }
}
