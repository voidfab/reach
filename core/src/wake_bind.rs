//! A phone's registration with a hosted push relay: which gateways may wake it.
//!
//! [`crate::wake`] is what a gateway asks. This is what the phone says to the relay, so that a gateway wakes a phone
//! only while that phone allows it. Whoever carries the two messages (a gateway, over the phone's link) can read
//! them and cannot change them:
//!
//! 1. [`Prove`]: the phone names its notification token. The relay pushes a one-time code to that token, which only
//!    a real install of the app receives.
//! 2. [`Bind`]: the phone returns the code ([`Proof`]), names its wake token and lists the gateways that may wake
//!    it. Once proven, a later bind needs no code until the binding runs out: it replaces the token and the list.
//!
//! Both are signed by the phone's reach key, the one its gateways paired with. Each statement opens with its own
//! domain line, so a signature over one is good for nothing else.
//!
//! Nothing here opens a socket. Tokens and codes are credentials: no `Debug` here prints one.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::wake::{bundle_ok, environment_ok, field, token_ok};

/// The first bytes of a [`Prove`] statement.
pub const PROVE_DOMAIN: &[u8] = b"vulpine-wake-relay-prove-v1\0";
/// The first bytes of a [`Bind`] statement.
pub const BIND_DOMAIN: &[u8] = b"vulpine-wake-relay-bind-v1\0";
/// The most gateways one phone lists.
pub const GATEWAYS_MAX: usize = 8;
/// A code's length in hex characters.
pub const NONCE_HEX: usize = 64;

/// Why a registration is refused. The word names the field, never its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindError {
    Token,
    AlertToken,
    Environment,
    Bundle,
    Nonce,
    Gateways,
}

impl BindError {
    pub fn as_str(self) -> &'static str {
        match self {
            BindError::Token => "bad_token",
            BindError::AlertToken => "bad_alert_token",
            BindError::Environment => "bad_environment",
            BindError::Bundle => "bad_bundle",
            BindError::Nonce => "bad_nonce",
            BindError::Gateways => "bad_gateways",
        }
    }
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for BindError {}

fn lower_hex(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The phone asks for a code at its notification token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Prove {
    /// When the phone asked, in unix milliseconds.
    pub sent_at_ms: u64,
    /// The app's notification token, lowercase hex: where the code is pushed.
    pub alert_token: String,
    /// The push environment the token was issued for, when the phone says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// The app build the token belongs to, when the phone says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
}

impl fmt::Debug for Prove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Prove(sent_at_ms {})", self.sent_at_ms)
    }
}

impl Prove {
    /// Whether every field has its shape.
    pub fn check(&self) -> Result<(), BindError> {
        if !token_ok(&self.alert_token) {
            return Err(BindError::AlertToken);
        }
        if !self.environment.as_deref().is_none_or(environment_ok) {
            return Err(BindError::Environment);
        }
        if !self.bundle_id.as_deref().is_none_or(bundle_ok) {
            return Err(BindError::Bundle);
        }
        Ok(())
    }

    /// The bytes the phone's key signs: the domain line, then each field in one fixed order, text behind its length.
    pub fn statement(&self) -> Result<Vec<u8>, BindError> {
        self.check()?;
        let mut out = PROVE_DOMAIN.to_vec();
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        field(&mut out, self.environment.as_deref().unwrap_or(""));
        field(&mut out, self.bundle_id.as_deref().unwrap_or(""));
        field(&mut out, &self.alert_token);
        Ok(out)
    }
}

/// The code a phone received, with what it was issued for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proof {
    /// The notification token the code was pushed to.
    pub alert_token: String,
    /// The code, [`NONCE_HEX`] lowercase hex characters.
    pub nonce: String,
    /// The unix second the push said the code was issued at.
    pub issued_at_s: u64,
}

/// The phone names its wake token and the gateways that may wake it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bind {
    /// When the phone sent this, in unix milliseconds. A relay takes only one newer than the phone's last.
    pub sent_at_ms: u64,
    /// The code, at the first bind and after a binding ran out. Absent: the phone is already proven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<Proof>,
    /// The wake token gateways hold, lowercase hex. Absent: the phone has none now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The reach keys of the gateways that may wake the token, each 64 lowercase hex characters. This list replaces
    /// the last one: a gateway left out may no longer wake the phone.
    #[serde(default)]
    pub gateways: Vec<String>,
}

impl fmt::Debug for Bind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Bind(sent_at_ms {}, gateways {}, proof {})",
            self.sent_at_ms,
            self.gateways.len(),
            self.proof.is_some()
        )
    }
}

impl Bind {
    /// Whether every field has its shape.
    pub fn check(&self) -> Result<(), BindError> {
        if !self.token.as_deref().is_none_or(token_ok) {
            return Err(BindError::Token);
        }
        if let Some(proof) = &self.proof {
            if !token_ok(&proof.alert_token) {
                return Err(BindError::AlertToken);
            }
            if !lower_hex(&proof.nonce, NONCE_HEX) {
                return Err(BindError::Nonce);
            }
        }
        let distinct = |at: usize| !self.gateways[..at].contains(&self.gateways[at]);
        if self.gateways.len() > GATEWAYS_MAX
            || !self.gateways.iter().all(|key| lower_hex(key, 64))
            || !(0..self.gateways.len()).all(distinct)
        {
            return Err(BindError::Gateways);
        }
        Ok(())
    }

    /// The bytes the phone's key signs: the domain line, the time, the wake token, one byte saying whether a proof
    /// follows and the proof's three fields when it does, then how many gateways and each one's 64 characters.
    pub fn statement(&self) -> Result<Vec<u8>, BindError> {
        self.check()?;
        let mut out = BIND_DOMAIN.to_vec();
        out.extend_from_slice(&self.sent_at_ms.to_be_bytes());
        field(&mut out, self.token.as_deref().unwrap_or(""));
        match &self.proof {
            Some(proof) => {
                out.push(1);
                field(&mut out, &proof.alert_token);
                field(&mut out, &proof.nonce);
                out.extend_from_slice(&proof.issued_at_s.to_be_bytes());
            }
            None => out.push(0),
        }
        // At most GATEWAYS_MAX, checked above.
        out.push(u8::try_from(self.gateways.len()).unwrap_or(u8::MAX));
        for gateway in &self.gateways {
            out.extend_from_slice(gateway.as_bytes());
        }
        Ok(out)
    }
}

fn envelope_ok(v: u32, phone: &str, signature: &str) -> bool {
    v == crate::wake::VERSION && lower_hex(phone, 64) && lower_hex(signature, 128)
}

/// The body of `POST /v1/prove`: a [`Prove`] with the phone's key and its signature over the statement.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProveRequest {
    pub v: u32,
    /// The phone's reach key, 64 lowercase hex characters.
    pub phone: String,
    /// Its Ed25519 signature over [`Prove::statement`], 128 lowercase hex characters.
    pub signature: String,
    pub prove: Prove,
}

/// The body of `POST /v1/bind`: a [`Bind`] with the phone's key and its signature over the statement.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindRequest {
    pub v: u32,
    pub phone: String,
    pub signature: String,
    pub bind: Bind,
}

impl ProveRequest {
    /// Whether this is this version's shape, every field well formed. The signature is not checked here.
    pub fn shaped(&self) -> bool {
        envelope_ok(self.v, &self.phone, &self.signature) && self.prove.check().is_ok()
    }
}

impl BindRequest {
    /// Whether this is this version's shape, every field well formed. The signature is not checked here.
    pub fn shaped(&self) -> bool {
        envelope_ok(self.v, &self.phone, &self.signature) && self.bind.check().is_ok()
    }
}

impl fmt::Debug for ProveRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProveRequest(v {})", self.v)
    }
}

impl fmt::Debug for BindRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BindRequest(v {})", self.v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Change = fn(&mut Bind);

    fn prove() -> Prove {
        Prove {
            sent_at_ms: 1_763_164_800_123,
            alert_token: "cd".repeat(32),
            environment: Some("production".to_string()),
            bundle_id: Some("com.example.phone".to_string()),
        }
    }

    fn bind() -> Bind {
        Bind {
            sent_at_ms: 1_763_164_800_123,
            proof: Some(Proof {
                alert_token: "cd".repeat(32),
                nonce: "0f".repeat(32),
                issued_at_s: 1_763_164_800,
            }),
            token: Some("ab".repeat(32)),
            gateways: vec!["11".repeat(32), "22".repeat(32)],
        }
    }

    #[test]
    fn each_statement_has_its_own_domain_and_changes_with_every_field() {
        let proved = prove().statement().unwrap();
        let bound = bind().statement().unwrap();
        assert!(proved.starts_with(PROVE_DOMAIN) && bound.starts_with(BIND_DOMAIN));
        assert!(!bound.starts_with(crate::wake::DOMAIN) && !proved.starts_with(BIND_DOMAIN));
        let changed: [Change; 8] = [
            |b| b.sent_at_ms += 1,
            |b| b.token = None,
            |b| b.token = Some("ef".repeat(32)),
            |b| b.proof = None,
            |b| b.proof.as_mut().unwrap().nonce = "1f".repeat(32),
            |b| b.proof.as_mut().unwrap().issued_at_s += 1,
            |b| b.gateways.truncate(1),
            |b| b.gateways.reverse(),
        ];
        for change in changed {
            let mut other = bind();
            change(&mut other);
            assert_ne!(other.statement().unwrap(), bound);
        }
        let mut other = prove();
        other.alert_token = "ce".repeat(32);
        assert_ne!(other.statement().unwrap(), proved);
        other = prove();
        other.bundle_id = None;
        assert_ne!(other.statement().unwrap(), proved);
    }

    #[test]
    fn a_field_out_of_shape_is_refused_by_its_name() {
        let cases: [(Change, BindError); 7] = [
            (|b| b.token = Some("AB".repeat(32)), BindError::Token),
            (
                |b| b.proof.as_mut().unwrap().alert_token = "x".to_string(),
                BindError::AlertToken,
            ),
            (
                |b| b.proof.as_mut().unwrap().nonce = "0f".repeat(31),
                BindError::Nonce,
            ),
            (|b| b.gateways.push("33".repeat(31)), BindError::Gateways),
            (|b| b.gateways.push("11".repeat(32)), BindError::Gateways),
            (
                |b| b.gateways = (0..9).map(|n| format!("{n:064x}")).collect(),
                BindError::Gateways,
            ),
            (|b| b.gateways.push("AA".repeat(32)), BindError::Gateways),
        ];
        for (change, why) in cases {
            let mut bad = bind();
            change(&mut bad);
            assert_eq!(bad.statement(), Err(why));
        }
        let mut bad = prove();
        bad.environment = Some("staging".to_string());
        assert_eq!(bad.statement(), Err(BindError::Environment));
        bad = prove();
        bad.bundle_id = Some("phone".to_string());
        assert_eq!(bad.statement(), Err(BindError::Bundle));
        bad = prove();
        bad.alert_token = "cd".repeat(300);
        assert_eq!(bad.statement(), Err(BindError::AlertToken));
    }

    #[test]
    fn a_bind_reads_from_json_with_its_defaults_and_prints_no_token_or_code() {
        let read: Bind = serde_json::from_str(r#"{"sent_at_ms":5}"#).unwrap();
        assert!(read.proof.is_none() && read.token.is_none() && read.gateways.is_empty());
        assert!(read.check().is_ok());
        assert!(serde_json::from_str::<Bind>(r#"{"sent_at_ms":5,"note":"hi"}"#).is_err());
        let shown = format!("{:?} {:?}", bind(), prove());
        assert!(!shown.contains("abab") && !shown.contains("cdcd") && !shown.contains("0f0f"));
    }

    #[test]
    fn a_request_is_shaped_only_with_this_version_a_key_a_signature_and_a_checked_body() {
        let good = BindRequest {
            v: 1,
            phone: "aa".repeat(32),
            signature: "bb".repeat(64),
            bind: bind(),
        };
        assert!(good.shaped());
        let changed: [fn(&mut BindRequest); 4] = [
            |r| r.v = 2,
            |r| r.phone = "AA".repeat(32),
            |r| r.signature = "bb".repeat(63),
            |r| r.bind.gateways.push("zz".repeat(32)),
        ];
        for change in changed {
            let mut bad = good.clone();
            change(&mut bad);
            assert!(!bad.shaped());
        }
        let asked = ProveRequest {
            v: 1,
            phone: "aa".repeat(32),
            signature: "bb".repeat(64),
            prove: prove(),
        };
        assert!(asked.shaped());
        let text = serde_json::to_string(&asked).unwrap();
        assert_eq!(serde_json::from_str::<ProveRequest>(&text).unwrap(), asked);
        assert!(serde_json::from_str::<ProveRequest>(&text.replace("\"v\"", "\"w\"")).is_err());
        let shown = format!("{asked:?} {good:?}");
        assert!(!shown.contains("aaaa") && !shown.contains("bbbb") && !shown.contains("cdcd"));
    }
}
