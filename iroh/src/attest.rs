//! Hardware attestation at pairing.
//!
//! At `pair`, a hardware key the device holds signs one statement naming the new EndpointId, and the helper verifies it
//! before it writes the row. **The statement** is fixed-layout bytes, so what was signed is unambiguous:
//!
//! ```text
//! "vulpine-reach-attest:1\0" | new EndpointId (32) | gateway EndpointId (32) | BLAKE3(invitation token) (32)
//! ```
//!
//! The invitation's label and role are bound through the token hash: the helper keeps them under that hash, one use.
//! (The label and role are not in the statement itself: the client never learns them before it pairs, so
//! the token hash stands for them.)
//!
//! **Kinds**: `ed25519` (a YubiKey PIV Ed25519 slot from firmware 5.7, or an OpenPGP Ed25519 key signing raw bytes) and
//! `p256` (ECDSA P-256 with SHA-256, DER signature: a YubiKey PIV P-256 slot, or a Secure Enclave key). The signer is an
//! [`Attester`]: in production an operator-chosen program ([`CommandAttester`]) that reads the statement in hex on stdin
//! and prints `<kind> <public key hex> <signature hex>`; the hardware call lives there (bring your own hardpoint).
//!
//! **When it is asked** ([`AttestMode`]): `sensitive` (the default once this lands) requires it for the `brain` and
//! `agent-signer` roles and for any row granted `vulpine/tcp/1` ([`needs_attestation`]), at the redeem and again at the
//! accept rule: such a row without an attestation is refused at load (close code [`crate::helper::CUSTODY`]). Rows
//! paired before custody carry `pre_custody` and read "re-pair needed". `off` is the off switch: the behavior before
//! custody, and no
//! new tcp grant at all (ssh needs an attested row).
//!
//! **What it proves.** A signature by some key over this pairing. With `[reach] attest_keys` set, only those public keys
//! may attest, which is what ties a row to the operator's own YubiKey or enclave. Without it a sensitive row is refused
//! `attestation-not-pinned` (an unpinned signature is one the holder of a stolen invitation can make
//! itself); only a policy built with `AttestPolicy::unpinned` takes any key (the PIV attestation certificate chain,
//! slot f9, is a later step). A signature by the new EndpointId itself is never an attestation.
//!
//! **At every admit** a stored row is held to the pins of the moment, not those of its pairing: a
//! sensitive row whose attesting key `attest_keys` no longer names (or any attested row while nothing is pinned) is
//! closed with CUSTODY and logged `admission=unpinned` ([`reach_core::pairing::Paired::custody_under`]).

use iroh::EndpointId;

/// The contract crate's attestation types, re-exported so `reach_iroh::attest` stays the path.
pub use reach_core::attest::{
    needs_attestation, AttestKind, AttestMode, AttestPolicy, AttestRefusal, Attestation, Attester,
    Signed, ATTEST_DOMAIN, MAX_ATTESTATION,
};

use crate::pairing::Token;

/// The statement a device's hardware signs for the pairing of `client` with `gateway` under `token`
/// ([`reach_core::attest::statement`], with iroh's key type).
pub fn statement(client: EndpointId, gateway: EndpointId, token: &Token) -> Vec<u8> {
    reach_core::attest::statement(&peer_id(client), &peer_id(gateway), &token.0)
}

/// An iroh endpoint id as the contract crate's key: the same 32 bytes.
pub fn peer_id(id: EndpointId) -> reach_core::PeerId {
    reach_core::PeerId::from_bytes(*id.as_bytes())
}

/// Parse `[reach] attest_keys`: comma-separated public keys in hex (32 bytes Ed25519, 65 bytes P-256 uncompressed).
pub fn parse_keys(text: &str) -> Result<Vec<Vec<u8>>, String> {
    reach_core::attest::parse_keys(text).ok_or_else(|| {
        "[reach] attest_keys: each key is 64 hex (Ed25519) or 130 hex starting 04 (P-256)"
            .to_string()
    })
}
