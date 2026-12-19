//! A built-in attester for pairing: the YubiKey's PIV slot 9d, the
//! P-256 key that already seals the helper's key ([`super::YkPiv`]), signs the pairing statement
//! ([`crate::attest::statement`]) with ECDSA over SHA-256, so `brain pair` and `signer pair` can meet
//! `attest = "sensitive"` on the gateway host without a separate signer program.
//!
//! **The card call** is GENERAL AUTHENTICATE as yubikit 5.9.0's `PivSession.sign` sends it for an EC key:
//! `00 87 11 9D | 7C { 82 (empty), 81 <SHA-256 of the statement> }`, answered `7C { 82 <DER signature> }`. The digest is
//! exactly the key's 32 bytes, so no truncation or padding applies. The answer is checked with ring's
//! `ECDSA_P256_SHA256_ASN1` ([`Signed::verifies`]) against the slot's public key (from GET METADATA) before it is
//! returned.
//!
//! **It signs only pairing statements**: the vulpine-reach-attest domain and the statement's exact length. Slot 9d has
//! PIN and touch policy never (a launchd helper cannot answer either), so anyone on the gateway host with the card plugged in
//! can ask it; restricting what it signs keeps it from being a general signing oracle for the key.
//!
//! **Refusals**, before the card is asked to sign: no card, two cards, an empty slot 9d, a key that is not P-256, and a
//! PIN or touch policy that would prompt ([`super::SlotMetadata::unfit`]). A card that still answers SECURITY CONDITION
//! NOT SATISFIED is refused too.
//!
//! Two ways in, one code path: `--attest-with builtin:piv` on `pair`, `brain pair` and `signer pair` (in process), and
//! The host's `custody attest`, which speaks [`crate::attest::CommandAttester`]'s stdin protocol for anything that
//! wants a signer program. `custody attest --print-key` prints the slot's public key for `[reach] attest_keys`.

use super::{
    apdu, digest, exchange, find, no_card, select, slot_metadata, tlvs, PivBus, PivCard,
    SlotMetadata, SystemBus, ALG_ECCP256, SHA256, SLOT_KEY_MANAGEMENT, SW_INCORRECT_PARAMETERS,
    SW_OK, SW_REFERENCE_NOT_FOUND, SW_SECURITY,
};
use crate::attest::{AttestKind, Attester, Signed, ATTEST_DOMAIN};
use crate::custody::CustodyError;
use crate::pairing::{hex, unhex};

/// The `--attest-with` word that names this attester instead of a program path.
pub const BUILTIN_PIV: &str = "builtin:piv";

/// A pairing statement's length: the domain, then three 32-byte fields.
pub use reach_core::attest::STATEMENT_LEN;

const TAG_DYN_AUTH: u8 = 0x7C;
const TAG_AUTH_RESPONSE: u8 = 0x82;
const TAG_AUTH_CHALLENGE: u8 = 0x81;
const INS_GENERAL_AUTHENTICATE: u8 = 0x87;

/// The attester over the YubiKey's PIV slot 9d.
pub struct PivAttester {
    bus: Box<dyn PivBus>,
}

impl PivAttester {
    /// The attester over this machine's smart-card readers.
    pub fn system() -> Self {
        Self::with_bus(Box::new(SystemBus))
    }

    pub fn with_bus(bus: Box<dyn PivBus>) -> Self {
        Self { bus }
    }

    /// The slot's public key (65 bytes, uncompressed), after the same refusals as a signature.
    pub fn public_key(&self) -> Result<Vec<u8>, CustodyError> {
        let cards = self.bus.cards()?;
        let card = one_card(&cards)?;
        Ok(fit_slot(card)?.public)
    }

    /// `[reach] attest_keys`' value for this card: the public key in hex.
    pub fn public_key_hex(&self) -> Result<String, CustodyError> {
        self.public_key().map(|key| hex(&key))
    }

    /// The signer-program protocol: a statement in hex in, one `p256 <public key hex> <signature hex>` line out.
    pub fn answer_line(&self, statement_hex: &str) -> Result<String, String> {
        let statement = unhex(statement_hex.trim())
            .ok_or_else(|| "the statement on stdin is not hex".to_string())?;
        let signed = self.attest(&statement)?;
        Ok(format!(
            "{} {} {}",
            signed.kind.word(),
            hex(&signed.public_key),
            hex(&signed.signature)
        ))
    }
}

impl Attester for PivAttester {
    fn attest(&self, statement: &[u8]) -> Result<Signed, String> {
        if statement.len() != STATEMENT_LEN || !statement.starts_with(ATTEST_DOMAIN) {
            return Err(
                "not a vulpine-reach pairing statement; slot 9d signs nothing else".to_string(),
            );
        }
        let cards = self.bus.cards().map_err(plain)?;
        let card = one_card(&cards).map_err(plain)?;
        let meta = fit_slot(card).map_err(plain)?;
        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest(&SHA256, statement).as_ref());
        let signature = card_sign(card, &hash).map_err(plain)?;
        let signed = Signed {
            kind: AttestKind::P256,
            public_key: meta.public,
            signature,
        };
        // The card's answer must verify against the key it reported, or it is not returned.
        if !signed.verifies(statement) {
            return Err(
                "the YubiKey's signature does not verify against slot 9d's key".to_string(),
            );
        }
        Ok(signed)
    }
}

/// The card's own reason, without the sealer's "reach is off" framing (an attester failing turns nothing off).
pub fn plain(err: CustodyError) -> String {
    match err {
        CustodyError::Absent(why) => why,
        other => other.to_string(),
    }
}

fn one_card<'a>(cards: &'a [Box<dyn PivCard + 'a>]) -> Result<&'a dyn PivCard, CustodyError> {
    match cards {
        [] => Err(no_card()),
        [card] => Ok(card.as_ref()),
        _ => Err(CustodyError::Absent(
            "more than one YubiKey is plugged in; leave only the one that attests".to_string(),
        )),
    }
}

fn fit_slot(card: &dyn PivCard) -> Result<SlotMetadata, CustodyError> {
    select(card)?;
    let meta = slot_metadata(card, SLOT_KEY_MANAGEMENT)?.ok_or_else(|| {
        CustodyError::Absent(
            "slot 9d holds no key; run `vulpine-reach custody enrol-piv` first".to_string(),
        )
    })?;
    match meta.unfit() {
        Some(why) => Err(CustodyError::Absent(why)),
        None => Ok(meta),
    }
}

/// GENERAL AUTHENTICATE as an ECDSA signature: `7C { 82 (empty), 81 <digest> }` for slot 9d with P-256.
pub(crate) fn sign_apdu(hash: &[u8; 32]) -> Vec<u8> {
    let mut inner = vec![
        TAG_AUTH_RESPONSE,
        0x00,
        TAG_AUTH_CHALLENGE,
        hash.len() as u8,
    ];
    inner.extend_from_slice(hash);
    let mut body = vec![TAG_DYN_AUTH, inner.len() as u8];
    body.extend_from_slice(&inner);
    apdu(
        INS_GENERAL_AUTHENTICATE,
        ALG_ECCP256,
        SLOT_KEY_MANAGEMENT,
        &body,
    )
}

fn card_sign(card: &dyn PivCard, hash: &[u8; 32]) -> Result<Vec<u8>, CustodyError> {
    let (data, sw) = exchange(card, &sign_apdu(hash))?;
    match sw {
        SW_OK => {}
        SW_SECURITY => {
            return Err(CustodyError::Absent(
                "the YubiKey wants its PIN or a touch for slot 9d (its policy is not never)"
                    .to_string(),
            ))
        }
        SW_INCORRECT_PARAMETERS | SW_REFERENCE_NOT_FOUND => {
            return Err(CustodyError::Absent(format!(
                "the YubiKey has no key in slot 9d to sign with (status {sw:04x})"
            )))
        }
        sw => {
            return Err(CustodyError::Absent(format!(
                "the YubiKey refused to sign (status {sw:04x})"
            )))
        }
    }
    let bad = || CustodyError::Absent("the YubiKey's signature is unreadable".to_string());
    let outer = tlvs(&data).ok_or_else(bad)?;
    let inner = tlvs(find(&outer, TAG_DYN_AUTH).ok_or_else(bad)?).ok_or_else(bad)?;
    let signature = find(&inner, TAG_AUTH_RESPONSE)
        .filter(|s| (8..=72).contains(&s.len()))
        .ok_or_else(bad)?;
    Ok(signature.to_vec())
}
