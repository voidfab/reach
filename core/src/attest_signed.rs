//! The pairing attestation's bytes and its check (feature `attest`).
//!
//! **The statement** is fixed-layout bytes, so what was signed is unambiguous:
//!
//! ```text
//! "vulpine-reach-attest:1\0" | new key (32) | gateway key (32) | BLAKE3(invitation token) (32)
//! ```
//!
//! The invitation's label and role are bound through the token hash: the gateway side keeps them under that hash,
//! one use. A signature by the new key itself is never an attestation.
//!
//! **Kinds**: Ed25519, and ECDSA P-256 with SHA-256 (a DER signature): what a YubiKey PIV slot, a Secure Enclave key
//! or a cloud KMS key produces. The signer is an [`Attester`]; the hardware call lives behind it.

use std::fmt;

use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519};

use super::{needs_attestation, AttestKind, AttestMode, AttestPolicy, AttestRefusal, Attestation};
use crate::hex::{hex, unhex};
use crate::roles::{Grants, Role};
use crate::PeerId;

/// The statement's domain separator: never a valid TLS, relay-handshake or delegation signature.
pub const ATTEST_DOMAIN: &[u8] = b"vulpine-reach-attest:1\0";

/// The statement's length: the domain, two keys and the token's hash.
pub const STATEMENT_LEN: usize = ATTEST_DOMAIN.len() + 96;

/// The longest attestation the pairing stream carries after the token.
pub const MAX_ATTESTATION: usize = 1 + 1 + 65 + 1 + 72;

/// The statement a device's hardware signs for the pairing of `client` with `gateway` under the invitation `token`.
pub fn statement(client: &PeerId, gateway: &PeerId, token: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(STATEMENT_LEN);
    out.extend_from_slice(ATTEST_DOMAIN);
    out.extend_from_slice(client.as_bytes());
    out.extend_from_slice(gateway.as_bytes());
    out.extend_from_slice(blake3::hash(token).as_bytes());
    out
}

/// A signature over a statement and the key that made it: what an [`Attester`] returns and what rides the pairing
/// stream after the token (`kind | len | public key | len | signature`).
#[derive(Clone, PartialEq, Eq)]
pub struct Signed {
    pub kind: AttestKind,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

impl fmt::Debug for Signed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signed")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Signed {
    /// True when the shapes hold and the signature verifies over `statement`.
    pub fn verifies(&self, statement: &[u8]) -> bool {
        if !self.kind.shape_ok(&self.public_key, &self.signature) {
            return false;
        }
        let alg: &dyn ring::signature::VerificationAlgorithm = match self.kind {
            AttestKind::Ed25519 => &ED25519,
            AttestKind::P256 => &ECDSA_P256_SHA256_ASN1,
        };
        UnparsedPublicKey::new(alg, &self.public_key)
            .verify(statement, &self.signature)
            .is_ok()
    }

    /// The bytes the pairing stream carries.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.kind.wire_byte(), self.public_key.len() as u8];
        out.extend_from_slice(&self.public_key);
        out.push(self.signature.len() as u8);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse [`Signed::encode`]'s bytes, all of them; None for anything else.
    pub fn decode(bytes: &[u8]) -> Option<Signed> {
        let (&kind, rest) = bytes.split_first()?;
        let kind = AttestKind::from_wire_byte(kind)?;
        let (&pk_len, rest) = rest.split_first()?;
        let (public_key, rest) = rest.split_at_checked(usize::from(pk_len))?;
        let (&sig_len, rest) = rest.split_first()?;
        if rest.len() != usize::from(sig_len) {
            return None;
        }
        let signed = Signed {
            kind,
            public_key: public_key.to_vec(),
            signature: rest.to_vec(),
        };
        kind.shape_ok(&signed.public_key, &signed.signature)
            .then_some(signed)
    }

    /// The row's stored form.
    pub fn stored(&self, attested_at: u64) -> Attestation {
        Attestation {
            kind: self.kind,
            public_key: hex(&self.public_key),
            signature: hex(&self.signature),
            attested_at,
        }
    }
}

impl AttestPolicy {
    /// Check an offered attestation for the redeem of an invitation for `role` with `grants` by the key whose bytes
    /// are `client` (a [`PeerId`], or a carrier's own key type).
    pub fn check(
        &self,
        role: Role,
        grants: &Grants,
        client: impl AsRef<[u8]>,
        statement: &[u8],
        offered: Option<&Signed>,
    ) -> Result<(), AttestRefusal> {
        let needed = self.mode == AttestMode::Sensitive && needs_attestation(role, grants);
        let Some(signed) = offered else {
            return if needed {
                Err(AttestRefusal::Needed)
            } else {
                Ok(())
            };
        };
        // A key attesting itself proves nothing; neither does a signature that does not verify.
        if signed.public_key == client.as_ref() || !signed.verifies(statement) {
            return Err(AttestRefusal::Invalid);
        }
        if !self.keys.is_empty() && !self.keys.contains(&signed.public_key) {
            return Err(AttestRefusal::NotPinned);
        }
        if needed && self.keys.is_empty() && !self.any_key {
            return Err(AttestRefusal::NotPinned);
        }
        Ok(())
    }
}

/// The device side: hardware that signs the pairing statement.
pub trait Attester {
    fn attest(&self, statement: &[u8]) -> Result<Signed, String>;
}

/// Parse a pinned-key list: comma-separated public keys in hex (32 bytes Ed25519, 65 bytes P-256 uncompressed).
/// None when an item is neither.
pub fn parse_keys(text: &str) -> Option<Vec<Vec<u8>>> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|item| unhex(item).filter(|k| k.len() == 32 || (k.len() == 65 && k[0] == 4)))
        .collect()
}

#[cfg(test)]
mod tests {
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    use super::*;

    fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    fn sign(pair: &Ed25519KeyPair, statement: &[u8]) -> Signed {
        Signed {
            kind: AttestKind::Ed25519,
            public_key: pair.public_key().as_ref().to_vec(),
            signature: pair.sign(statement).as_ref().to_vec(),
        }
    }

    fn pairing() -> (PeerId, Vec<u8>) {
        let client = PeerId::from_bytes([7; 32]);
        let said = statement(&client, &PeerId::from_bytes([9; 32]), &[3; 32]);
        (client, said)
    }

    #[test]
    fn the_statement_is_the_domain_two_keys_and_the_tokens_hash() {
        let (_, said) = pairing();
        assert_eq!(said.len(), STATEMENT_LEN);
        assert!(said.starts_with(ATTEST_DOMAIN));
        let rest = &said[ATTEST_DOMAIN.len()..];
        assert_eq!(&rest[..32], &[7; 32]);
        assert_eq!(&rest[32..64], &[9; 32]);
        assert_eq!(&rest[64..], blake3::hash(&[3; 32]).as_bytes());
    }

    #[test]
    fn a_signature_verifies_only_over_its_own_statement() {
        let (_, said) = pairing();
        let signed = sign(&keypair(), &said);
        assert!(signed.verifies(&said));
        let other = statement(
            &PeerId::from_bytes([8; 32]),
            &PeerId::from_bytes([9; 32]),
            &[3; 32],
        );
        assert!(!signed.verifies(&other));
        assert_eq!(Signed::decode(&signed.encode()), Some(signed.clone()));
        assert!(signed.encode().len() <= MAX_ATTESTATION);
        assert_eq!(Signed::decode(&signed.encode()[..10]), None);
        assert!(
            !format!("{signed:?}").contains("signature"),
            "Debug shows no key or signature"
        );
    }

    #[test]
    fn the_policy_asks_only_sensitive_rows_and_refuses_self_signed_and_unpinned_keys() {
        let (client, said) = pairing();
        let brain = Grants::for_role(Role::Brain);
        let plain = Grants::for_role(Role::Client);
        let policy = AttestPolicy::sensitive();
        assert_eq!(
            policy.check(Role::Client, &plain, client, &said, None),
            Ok(())
        );
        assert_eq!(
            policy.check(Role::Brain, &brain, client, &said, None),
            Err(AttestRefusal::Needed)
        );
        assert_eq!(
            AttestPolicy::off().check(Role::Brain, &brain, client, &said, None),
            Ok(())
        );

        let pair = keypair();
        let signed = sign(&pair, &said);
        // With nothing pinned, a sensitive row's attestation proves nothing, so it is refused
        // unless the policy takes any key outright. A plain row that offers one is not asked, so it still pairs.
        assert_eq!(
            policy.check(Role::Brain, &brain, client, &said, Some(&signed)),
            Err(AttestRefusal::NotPinned),
            "a sensitive row attested by an unpinned key, nothing pinned"
        );
        assert_eq!(
            policy.check(Role::Client, &plain, client, &said, Some(&signed)),
            Ok(())
        );
        assert_eq!(
            AttestPolicy::unpinned().check(Role::Brain, &brain, client, &said, Some(&signed)),
            Ok(())
        );
        let policy = AttestPolicy::unpinned();
        let own = PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
        assert_eq!(
            policy.check(Role::Brain, &brain, own, &said, Some(&signed)),
            Err(AttestRefusal::Invalid),
            "a key attesting itself"
        );
        let pinned_elsewhere = AttestPolicy {
            keys: vec![vec![1; 32]],
            ..AttestPolicy::sensitive()
        };
        assert_eq!(
            pinned_elsewhere.check(Role::Brain, &brain, client, &said, Some(&signed)),
            Err(AttestRefusal::NotPinned)
        );
        let pinned_here = AttestPolicy {
            keys: vec![signed.public_key.clone()],
            ..AttestPolicy::sensitive()
        };
        assert_eq!(
            pinned_here.check(Role::Brain, &brain, client, &said, Some(&signed)),
            Ok(())
        );
    }

    #[test]
    fn pinned_keys_are_ed25519_or_uncompressed_p256_hex() {
        let ed = "ab".repeat(32);
        let p256 = format!("04{}", "cd".repeat(64));
        assert_eq!(
            parse_keys(&format!("{ed}, {p256},")).map(|k| k.len()),
            Some(2)
        );
        assert_eq!(parse_keys(""), Some(Vec::new()));
        assert_eq!(parse_keys("abcd"), None);
        assert_eq!(parse_keys(&format!("05{}", "cd".repeat(64))), None);
    }
}
