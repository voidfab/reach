//! A wake request to a hosted push relay: what a gateway asks, and the bytes it signs.
//!
//! A gateway whose app build it cannot push to itself asks a relay to wake one device token. The request carries no
//! words: the wake's kind, when it was sent, how long it may be kept, the token and the build the token names. The
//! gateway proves who asks with its reach key, the one a phone paired with, so the relay holds no credential it
//! issued and a gateway holds none of the relay's.
//!
//! - [`Ask`]: the request's fields, checked.
//! - [`Ask::statement`]: the bytes the gateway's key signs. They open with a fixed domain line, so a signature over
//!   them is good for nothing else.
//! - `verify` (feature `attest`): the relay's check of that signature.
//!
//! Nothing here opens a socket. A token is a credential: [`Ask`]'s `Debug` prints none of it.

use std::fmt;

use serde::{Deserialize, Serialize};

/// The first bytes of every statement.
pub const DOMAIN: &[u8] = b"vulpine-wake-relay-v1\0";
/// The request's version on the wire.
pub const VERSION: u32 = 1;
/// The wake kinds a relay takes.
pub const KINDS: [&str; 3] = ["reply", "announce", "ask"];
/// The push environments a token may name.
pub const ENVIRONMENTS: [&str; 2] = ["sandbox", "production"];
/// The longest a wake may be kept, in seconds.
pub const KEEP_MAX_S: u32 = 30;
/// A token's length in hex characters.
pub const TOKEN_HEX: std::ops::RangeInclusive<usize> = 32..=512;
/// The longest bundle id.
pub const BUNDLE_MAX: usize = 155;

/// Why an ask is refused. The word names the field, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AskError {
    Kind,
    Keep,
    Token,
    Environment,
    Bundle,
}

impl AskError {
    pub fn as_str(self) -> &'static str {
        match self {
            AskError::Kind => "bad_kind",
            AskError::Keep => "bad_keep",
            AskError::Token => "bad_token",
            AskError::Environment => "bad_environment",
            AskError::Bundle => "bad_bundle",
        }
    }
}

impl fmt::Display for AskError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for AskError {}

/// One wake request.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ask {
    /// One of [`KINDS`].
    pub kind: String,
    /// When the gateway started the wake, in unix milliseconds. A relay refuses one too old or too far ahead.
    pub sent_at_ms: u64,
    /// How many seconds the push service may keep the wake; 0: one try.
    #[serde(default)]
    pub keep_s: u32,
    /// The device token, lowercase hex.
    pub token: String,
    /// The push environment the token was issued for, when the device said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// The app build the token belongs to, when the device said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
}

/// The kind and the times only: a token is never formatted.
impl fmt::Debug for Ask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Ask({}, sent_at_ms {}, keep_s {})",
            self.kind, self.sent_at_ms, self.keep_s
        )
    }
}

pub(crate) fn field(out: &mut Vec<u8>, text: &str) {
    // Every field is checked far below 65,536 bytes before this is called.
    out.extend_from_slice(&u16::try_from(text.len()).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(text.as_bytes());
}

/// A device token's shape: an even number of lowercase hex characters, within [`TOKEN_HEX`].
pub(crate) fn token_ok(token: &str) -> bool {
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    TOKEN_HEX.contains(&token.len()) && token.len().is_multiple_of(2) && token.bytes().all(hex)
}

/// One of [`ENVIRONMENTS`].
pub(crate) fn environment_ok(environment: &str) -> bool {
    ENVIRONMENTS.contains(&environment)
}

/// A bundle id's shape.
pub(crate) fn bundle_ok(bundle: &str) -> bool {
    !bundle.is_empty()
        && bundle.len() <= BUNDLE_MAX
        && bundle.contains('.')
        && bundle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

impl Ask {
    /// Whether every field has its shape.
    pub fn check(&self) -> Result<(), AskError> {
        if !KINDS.contains(&self.kind.as_str()) {
            return Err(AskError::Kind);
        }
        if self.keep_s > KEEP_MAX_S {
            return Err(AskError::Keep);
        }
        if !token_ok(&self.token) {
            return Err(AskError::Token);
        }
        if !self.environment.as_deref().is_none_or(environment_ok) {
            return Err(AskError::Environment);
        }
        if !self.bundle_id.as_deref().is_none_or(bundle_ok) {
            return Err(AskError::Bundle);
        }
        Ok(())
    }

    /// The bytes the gateway's key signs: the domain line, then each field behind its length, in one fixed order.
    /// An absent environment or bundle is an empty field. Refused when a field has not its shape.
    pub fn statement(&self) -> Result<Vec<u8>, AskError> {
        self.check()?;
        let mut out = DOMAIN.to_vec();
        field(&mut out, &self.kind);
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        out.extend_from_slice(&self.keep_s.to_be_bytes());
        field(&mut out, self.environment.as_deref().unwrap_or(""));
        field(&mut out, self.bundle_id.as_deref().unwrap_or(""));
        field(&mut out, &self.token);
        Ok(out)
    }
}

/// Whether `signature` is `gateway`'s Ed25519 signature over `statement`. A phone's signature over a
/// [`crate::wake_bind`] statement is checked the same way, with the phone's key.
#[cfg(feature = "attest")]
pub fn verify(gateway: &crate::PeerId, statement: &[u8], signature: &[u8]) -> bool {
    use ring::signature::{UnparsedPublicKey, ED25519};
    UnparsedPublicKey::new(&ED25519, gateway.as_bytes())
        .verify(statement, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One change to an ask.
    type Change = fn(&mut Ask);

    fn ask() -> Ask {
        Ask {
            kind: "announce".to_string(),
            sent_at_ms: 1_763_164_800_123,
            keep_s: 30,
            token: "ab".repeat(32),
            environment: Some("production".to_string()),
            bundle_id: Some("com.example.phone".to_string()),
        }
    }

    #[test]
    fn a_statement_opens_with_the_domain_and_changes_with_every_field() {
        let base = ask().statement().unwrap();
        assert!(base.starts_with(DOMAIN));
        let changed: [Change; 6] = [
            |a| a.kind = "reply".to_string(),
            |a| a.sent_at_ms += 1,
            |a| a.keep_s = 0,
            |a| a.token = "cd".repeat(32),
            |a| a.environment = None,
            |a| a.bundle_id = Some("com.example.phone.dev".to_string()),
        ];
        for change in changed {
            let mut other = ask();
            change(&mut other);
            assert_ne!(other.statement().unwrap(), base);
        }
        // A field's bytes cannot slide into its neighbor: each sits behind its own length.
        let mut slid = ask();
        slid.environment = None;
        slid.bundle_id = Some("production.com.example.phone".to_string());
        assert_ne!(slid.statement().unwrap(), base);
    }

    #[test]
    fn a_field_out_of_shape_is_refused_by_its_name() {
        let cases: [(Change, AskError); 7] = [
            (|a| a.kind = "text".to_string(), AskError::Kind),
            (|a| a.keep_s = 31, AskError::Keep),
            (|a| a.token = "AB".repeat(32), AskError::Token),
            (|a| a.token = "abc".to_string(), AskError::Token),
            (|a| a.token = "ab".repeat(300), AskError::Token),
            (
                |a| a.environment = Some("staging".to_string()),
                AskError::Environment,
            ),
            (
                |a| a.bundle_id = Some("phone".to_string()),
                AskError::Bundle,
            ),
        ];
        for (change, why) in cases {
            let mut bad = ask();
            change(&mut bad);
            assert_eq!(bad.statement(), Err(why));
        }
    }

    #[test]
    fn an_ask_reads_from_json_refuses_an_unknown_field_and_never_prints_its_token() {
        let text = format!(
            r#"{{"kind":"reply","sent_at_ms":5,"token":"{}"}}"#,
            "ab".repeat(32)
        );
        let read: Ask = serde_json::from_str(&text).unwrap();
        assert_eq!((read.keep_s, read.environment.as_deref()), (0, None));
        assert!(read.check().is_ok());
        let extra = text.replace("\"kind\"", "\"text\":\"hi\",\"kind\"");
        assert!(serde_json::from_str::<Ask>(&extra).is_err());
        assert!(!format!("{:?}", ask()).contains("abab"));
    }

    #[cfg(feature = "attest")]
    #[test]
    fn only_the_gateways_own_signature_over_the_statement_verifies() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let gateway = crate::PeerId::from_bytes(pair.public_key().as_ref().try_into().unwrap());
        let statement = ask().statement().unwrap();
        let signature = pair.sign(&statement);
        assert!(verify(&gateway, &statement, signature.as_ref()));
        let mut other = ask();
        other.sent_at_ms += 1;
        assert!(!verify(
            &gateway,
            &other.statement().unwrap(),
            signature.as_ref()
        ));
        assert!(!verify(
            &crate::PeerId::from_bytes([7; 32]),
            &statement,
            signature.as_ref()
        ));
        assert!(!verify(&gateway, &statement, &signature.as_ref()[..63]));
    }
}
