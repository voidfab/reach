//! A passkey as a paired key (the door hello's `webauthn` proof).
//!
//! A browser may prove a paired key to a door with a WebAuthn assertion in place of an Ed25519 signature. The row
//! then holds a [`Passkey`] block, and the row's [`PeerId`] is the SHA-256 of the credential's public key.
//!
//! - **The key** is ECDSA P-256, as the browser's `getPublicKey()` gives it ([`point_of_spki`]). No attestation is
//!   read: the one-use invitation vouches for the key at pairing.
//! - **The site** is fixed by the gateway at pairing, from the page it hands out ([`Site::of_page`]), never by the
//!   client. An assertion made for another site or by another page is refused.
//! - **An assertion** ([`Assertion`]) proves one statement: its client data must carry the statement's SHA-256 as
//!   the challenge. The authenticator must say the user was present, and that the user was verified when the row
//!   asks for it.
//! - **The assertion carries the public key**, and the row's id is that key's hash. So a door checks the proof
//!   with no paired list in hand ([`proves`]), as it checks an Ed25519 signature, and only then reads the row and
//!   holds the assertion to it ([`agrees`]): the page's origin, the site and the row's policy.
//! - **The client data is checked without a parser.** WebAuthn fixes the order of its first three members (`type`,
//!   `challenge`, `origin`), so the check is a comparison with the bytes they must be.
//!
//! The check ([`verify`]) and the id ([`peer_of`]) are behind the `attest` feature, with the rest of this crate's
//! cryptography. Nothing here is logged: a refusal is a closed word.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::hex::{hex, unhex};

/// An uncompressed SEC1 P-256 point: `4`, then X and Y.
pub const POINT_BYTES: usize = 65;
/// A P-256 public key as SubjectPublicKeyInfo DER: what a browser's `getPublicKey()` returns.
pub const SPKI_BYTES: usize = 91;
/// The longest credential id (WebAuthn's own limit).
pub const CREDENTIAL_ID_MAX: usize = 1023;
/// The authenticator data's fixed part: the site's hash, the flags and the signature counter.
pub const AUTH_DATA_MIN: usize = 37;
/// The longest authenticator data an assertion may carry (the fixed part, and extensions this check ignores).
pub const AUTH_DATA_MAX: usize = 512;
/// The longest client data an assertion may carry.
pub const CLIENT_DATA_MAX: usize = 1024;
/// The first byte of a passkey in the pairing message, after the invitation's token. An attestation's kinds are 1
/// and 2 ([`crate::attest::AttestKind::wire_byte`]), so the three cannot be mistaken for each other.
pub const PAIR_TAG: u8 = 3;
/// The longest passkey block the pairing message carries.
pub const PAIR_BLOCK_MAX: usize = 1 + SPKI_BYTES + 2 + CREDENTIAL_ID_MAX;
// The token and the largest block fit the pairing stream's read with room to spare.
const _: () = assert!(32 + PAIR_BLOCK_MAX < 2048);

/// The authenticator's flags this check reads.
pub mod flag {
    /// The user was present (a touch).
    pub const PRESENT: u8 = 0x01;
    /// The user was verified (a PIN or a biometric).
    pub const VERIFIED: u8 = 0x04;
    /// The credential may be backed up (a synced passkey).
    pub const BACKUP_ELIGIBLE: u8 = 0x08;
    /// The credential is backed up now.
    pub const BACKED_UP: u8 = 0x10;
}

/// Everything before the point in a P-256 SubjectPublicKeyInfo: the algorithm (`id-ecPublicKey`, `prime256v1`) and
/// the bit string's header.
const SPKI_HEAD: [u8; SPKI_BYTES - POINT_BYTES] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The point inside a P-256 SubjectPublicKeyInfo; None for any other bytes. Only the shape is checked here: a
/// point that is not on the curve verifies nothing later.
pub fn point_of_spki(spki: &[u8]) -> Option<[u8; POINT_BYTES]> {
    let point = spki.strip_prefix(&SPKI_HEAD)?;
    let point = <[u8; POINT_BYTES]>::try_from(point).ok()?;
    (point[0] == 4).then_some(point)
}

/// A point as the SubjectPublicKeyInfo a browser would hand over.
pub fn spki_of_point(point: &[u8; POINT_BYTES]) -> Vec<u8> {
    let mut out = SPKI_HEAD.to_vec();
    out.extend_from_slice(point);
    out
}

/// The signature algorithm of a passkey row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    /// ECDSA P-256 with SHA-256 (COSE algorithm -7).
    Es256,
}

/// The site a passkey is bound to: the relying-party id, and the one page origin that may use it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    /// The page's host name, lowercase: WebAuthn's relying-party id.
    pub rp_id: String,
    /// The page's origin: scheme, host and a port that is not the scheme's own.
    pub origin: String,
}

impl Site {
    /// The site of the page at `url`. None unless it is an `https` page under a host name, or an `http` page on
    /// `localhost` (the one plain-http host a browser treats as secure). A passkey cannot be bound to an address.
    pub fn of_page(url: &str) -> Option<Site> {
        let (scheme, rest) = url.split_once("://")?;
        let default_port = match scheme {
            "https" => 443,
            "http" => 80,
            _ => return None,
        };
        let authority = rest.split(['/', '?', '#']).next()?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        let host = host.to_ascii_lowercase();
        if !host_ok(&host) || (scheme == "http" && host != "localhost") {
            return None;
        }
        let port = match port {
            None => default_port,
            Some(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
                text.parse::<u16>().ok().filter(|port| *port != 0)?
            }
            Some(_) => return None,
        };
        let origin = if port == default_port {
            format!("{scheme}://{host}")
        } else {
            format!("{scheme}://{host}:{port}")
        };
        Some(Site {
            rp_id: host,
            origin,
        })
    }
}

/// A host name: labels of letters, digits and hyphens, at most 253 bytes, and not an IPv4 address.
fn host_ok(host: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    let numeric = host.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    !host.is_empty() && host.len() <= 253 && !numeric && host.split('.').all(label_ok)
}

/// What a paired row stores of its passkey. Public values only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passkey {
    /// The credential's id, hex.
    pub credential_id: String,
    /// The credential's public key as an uncompressed P-256 point, hex.
    pub public_key: String,
    pub algorithm: Algorithm,
    /// The relying-party id the passkey was made for.
    pub rp_id: String,
    /// The one page origin whose assertions are taken.
    pub origin: String,
    /// Each connect must show the user was verified, not only present.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub verify: bool,
}

/// The site and the policy. Never the key or the credential's id.
impl fmt::Debug for Passkey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Passkey")
            .field("rp_id", &self.rp_id)
            .field("verify", &self.verify)
            .finish_non_exhaustive()
    }
}

impl Passkey {
    /// The row block for a passkey paired through `site`'s page.
    pub fn new(block: &PairBlock, site: &Site, verify: bool) -> Passkey {
        Passkey {
            credential_id: hex(&block.credential_id),
            public_key: hex(&block.point),
            algorithm: Algorithm::Es256,
            rp_id: site.rp_id.clone(),
            origin: site.origin.clone(),
            verify,
        }
    }

    /// What a door checks an assertion against; None when the stored key is not a point.
    pub fn rule(&self) -> Option<Rule> {
        let point = <[u8; POINT_BYTES]>::try_from(unhex(&self.public_key)?).ok()?;
        (point[0] == 4 && site_text_ok(&self.rp_id) && site_text_ok(&self.origin)).then(|| Rule {
            point,
            rp_id: self.rp_id.clone(),
            origin: self.origin.clone(),
            verify: self.verify,
        })
    }
}

/// Text that is written into the expected client data as it is: printable ASCII with no quote and no backslash,
/// so its JSON form is itself.
fn site_text_ok(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 300
        && text
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

/// What a door checks an assertion against: the row's key, its site and its policy.
#[derive(Clone, PartialEq, Eq)]
pub struct Rule {
    pub point: [u8; POINT_BYTES],
    pub rp_id: String,
    pub origin: String,
    pub verify: bool,
}

impl fmt::Debug for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rule")
            .field("rp_id", &self.rp_id)
            .field("verify", &self.verify)
            .finish_non_exhaustive()
    }
}

/// A passkey in the pairing message: `3 | SubjectPublicKeyInfo (91) | u16 length | credential id`.
#[derive(Clone, PartialEq, Eq)]
pub struct PairBlock {
    pub point: [u8; POINT_BYTES],
    pub credential_id: Vec<u8>,
}

impl fmt::Debug for PairBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PairBlock(..)")
    }
}

impl PairBlock {
    /// None when the credential id is empty or longer than [`CREDENTIAL_ID_MAX`].
    pub fn encode(&self) -> Option<Vec<u8>> {
        let len = u16::try_from(self.credential_id.len()).ok()?;
        if self.point[0] != 4
            || self.credential_id.is_empty()
            || self.credential_id.len() > CREDENTIAL_ID_MAX
        {
            return None;
        }
        let mut out = Vec::with_capacity(1 + SPKI_BYTES + 2 + self.credential_id.len());
        out.push(PAIR_TAG);
        out.extend_from_slice(&spki_of_point(&self.point));
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.credential_id);
        Some(out)
    }

    /// Parse [`PairBlock::encode`]'s bytes, all of them; None for anything else.
    pub fn decode(bytes: &[u8]) -> Option<PairBlock> {
        let rest = bytes.strip_prefix(&[PAIR_TAG])?;
        let (spki, rest) = rest.split_at_checked(SPKI_BYTES)?;
        let point = point_of_spki(spki)?;
        let (len, id) = rest.split_first_chunk::<2>()?;
        let len = usize::from(u16::from_be_bytes(*len));
        (len == id.len() && (1..=CREDENTIAL_ID_MAX).contains(&len)).then(|| PairBlock {
            point,
            credential_id: id.to_vec(),
        })
    }
}

/// A WebAuthn assertion as the door hello carries it (proof kind 2):
/// `public key (65) | u16 length | authenticator data | u16 length | client data | u8 length | signature`.
#[derive(Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The credential's public key, an uncompressed P-256 point. The answer's key is its SHA-256.
    pub point: [u8; POINT_BYTES],
    pub auth_data: Vec<u8>,
    /// The client data's JSON bytes, exactly as the browser returned them.
    pub client_data: Vec<u8>,
    /// An ECDSA signature, DER.
    pub signature: Vec<u8>,
}

impl fmt::Debug for Assertion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Assertion(..)")
    }
}

impl Assertion {
    fn shaped(&self) -> bool {
        self.point[0] == 4
            && (AUTH_DATA_MIN..=AUTH_DATA_MAX).contains(&self.auth_data.len())
            && (1..=CLIENT_DATA_MAX).contains(&self.client_data.len())
            && (8..=72).contains(&self.signature.len())
    }

    /// None when a part is outside its bounds.
    pub fn encode(&self) -> Option<Vec<u8>> {
        if !self.shaped() {
            return None;
        }
        let mut out = Vec::with_capacity(
            POINT_BYTES + 5 + self.auth_data.len() + self.client_data.len() + self.signature.len(),
        );
        out.extend_from_slice(&self.point);
        out.extend_from_slice(&u16::try_from(self.auth_data.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&self.auth_data);
        out.extend_from_slice(&u16::try_from(self.client_data.len()).ok()?.to_be_bytes());
        out.extend_from_slice(&self.client_data);
        out.push(u8::try_from(self.signature.len()).ok()?);
        out.extend_from_slice(&self.signature);
        Some(out)
    }

    /// Parse [`Assertion::encode`]'s bytes, all of them; None for anything else.
    pub fn decode(bytes: &[u8]) -> Option<Assertion> {
        fn part(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
            let (len, rest) = bytes.split_first_chunk::<2>()?;
            rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
        }
        let (point, rest) = bytes.split_first_chunk::<POINT_BYTES>()?;
        let (auth_data, rest) = part(rest)?;
        let (client_data, rest) = part(rest)?;
        let (&len, signature) = rest.split_first()?;
        let assertion = Assertion {
            point: *point,
            auth_data: auth_data.to_vec(),
            client_data: client_data.to_vec(),
            signature: signature.to_vec(),
        };
        (usize::from(len) == signature.len() && assertion.shaped()).then_some(assertion)
    }
}

/// Why an assertion was refused. A door answers one word for all of them (`proof`); these are for its own log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// A part is outside its bounds.
    Shape,
    /// The key the assertion carries is not the key the answer names.
    Key,
    /// The client data is not an assertion's, for this statement, from the row's page.
    ClientData,
    /// The authenticator data names another site.
    Site,
    /// The authenticator does not say the user was present.
    Presence,
    /// The row asks for user verification and the authenticator does not say it happened.
    Verification,
    /// The signature does not verify under the row's key.
    Signature,
}

impl Refused {
    pub fn as_str(self) -> &'static str {
        match self {
            Refused::Shape => "shape",
            Refused::Key => "key",
            Refused::ClientData => "client_data",
            Refused::Site => "site",
            Refused::Presence => "presence",
            Refused::Verification => "verification",
            Refused::Signature => "signature",
        }
    }
}

/// Base64url with no padding, as WebAuthn writes a challenge.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let word = chunk.iter().enumerate().fold(0u32, |word, (at, byte)| {
            word | u32::from(*byte) << (16 - 8 * at)
        });
        for at in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(word >> (18 - 6 * at) & 63) as usize]));
        }
    }
    out
}

/// True when `needle` occurs in `hay`.
#[cfg(feature = "attest")]
fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The bytes an assertion's client data must begin with for `challenge` (already base64url) from `origin`.
/// WebAuthn serializes `type`, `challenge` and `origin` first and in this order, so no parser reads the rest.
pub fn client_data_head(challenge: &str, origin: &str) -> Vec<u8> {
    let mut out = client_data_open(challenge);
    out.extend_from_slice(origin.as_bytes());
    out.push(b'"');
    out
}

/// [`client_data_head`] up to where the origin begins: what is checked before a door knows the row.
pub fn client_data_open(challenge: &str) -> Vec<u8> {
    format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":""#).into_bytes()
}

#[cfg(feature = "attest")]
mod checked {
    use ring::digest::{digest, SHA256};
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    use super::{
        base64url, client_data_head, client_data_open, contains, flag, Assertion, Refused, Rule,
        POINT_BYTES,
    };
    use crate::PeerId;

    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest(&SHA256, bytes).as_ref());
        out
    }

    /// The id of a passkey row: the SHA-256 of the credential's public key as an uncompressed point.
    pub fn peer_of(point: &[u8; POINT_BYTES]) -> PeerId {
        PeerId::from_bytes(sha256(point))
    }

    /// The challenge a browser is asked to sign for `statement`: its SHA-256.
    pub fn challenge_of(statement: &[u8]) -> [u8; 32] {
        sha256(statement)
    }

    /// Whether `assertion` proves the key `peer` for `statement`, with no paired list in hand. On success, the
    /// authenticator's flags.
    ///
    /// Checked in this order: the parts' bounds; that the key the assertion carries hashes to `peer`; that the
    /// client data is an assertion's and carries the statement's SHA-256 as its challenge; the user-present flag;
    /// the signature over the authenticator data and the client data's SHA-256. Which page and which site the
    /// assertion was made for is the row's to say ([`agrees`]). The signature counter is not read: a synced
    /// passkey always reports zero.
    pub fn proves(peer: &PeerId, statement: &[u8], assertion: &Assertion) -> Result<u8, Refused> {
        if !assertion.shaped() {
            return Err(Refused::Shape);
        }
        if peer_of(&assertion.point) != *peer {
            return Err(Refused::Key);
        }
        let open = client_data_open(&base64url(&challenge_of(statement)));
        if !assertion.client_data.starts_with(&open) {
            return Err(Refused::ClientData);
        }
        let flags = assertion.auth_data[32];
        if flags & flag::PRESENT == 0 {
            return Err(Refused::Presence);
        }
        let mut signed = assertion.auth_data.clone();
        signed.extend_from_slice(&sha256(&assertion.client_data));
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, assertion.point)
            .verify(&signed, &assertion.signature)
            .map_err(|_| Refused::Signature)?;
        Ok(flags)
    }

    /// Whether an assertion that [`proves`] its key is one `rule`'s row takes: made by the row's key, from the
    /// row's page, for the row's site, with the user verified when the row asks.
    pub fn agrees(rule: &Rule, statement: &[u8], assertion: &Assertion) -> Result<(), Refused> {
        if !assertion.shaped() {
            return Err(Refused::Shape);
        }
        if rule.point != assertion.point {
            return Err(Refused::Key);
        }
        let head = client_data_head(&base64url(&challenge_of(statement)), &rule.origin);
        let after = assertion
            .client_data
            .strip_prefix(head.as_slice())
            .ok_or(Refused::ClientData)?;
        if !matches!(after.first(), Some(b',' | b'}')) {
            return Err(Refused::ClientData);
        }
        // An assertion made in a frame on another site is not from the row's page. WebAuthn's
        // client data serialization writes `"crossOrigin":true` byte for byte, and `topOrigin` only beside it.
        if contains(after, br#""crossOrigin":true"#) || contains(after, br#""topOrigin""#) {
            return Err(Refused::ClientData);
        }
        let (site, rest) = assertion.auth_data.split_at(32);
        if site != sha256(rule.rp_id.as_bytes()) {
            return Err(Refused::Site);
        }
        if rule.verify && rest[0] & flag::VERIFIED == 0 {
            return Err(Refused::Verification);
        }
        Ok(())
    }

    /// Both checks for one row: [`proves`] under the row's key, then [`agrees`]. The authenticator's flags.
    pub fn verify(rule: &Rule, statement: &[u8], assertion: &Assertion) -> Result<u8, Refused> {
        let flags = proves(&peer_of(&rule.point), statement, assertion)?;
        agrees(rule, statement, assertion)?;
        Ok(flags)
    }
}

#[cfg(feature = "attest")]
pub use checked::{agrees, challenge_of, peer_of, proves, verify};

#[cfg(test)]
mod tests {
    use super::*;

    fn point(seed: u8) -> [u8; POINT_BYTES] {
        let mut point = [seed; POINT_BYTES];
        point[0] = 4;
        point
    }

    #[test]
    fn a_browsers_public_key_is_ninety_one_bytes_of_one_shape() {
        let spki = spki_of_point(&point(7));
        assert_eq!(spki.len(), SPKI_BYTES);
        assert_eq!(point_of_spki(&spki), Some(point(7)));
        let mut other_curve = spki.clone();
        other_curve[22] ^= 1;
        assert_eq!(point_of_spki(&other_curve), None);
        let mut compressed = spki.clone();
        compressed[26] = 2;
        assert_eq!(point_of_spki(&compressed), None);
        assert_eq!(point_of_spki(&spki[..90]), None);
        let mut longer = spki;
        longer.push(0);
        assert_eq!(point_of_spki(&longer), None);
    }

    #[test]
    fn a_site_is_a_named_https_page_or_localhost() {
        let site = |url: &str| Site::of_page(url).map(|s| (s.rp_id, s.origin));
        let named = |rp: &str, origin: &str| Some((rp.to_string(), origin.to_string()));
        assert_eq!(
            site("https://Door.Example.com/door.html#v=1"),
            named("door.example.com", "https://door.example.com")
        );
        assert_eq!(
            site("https://door.example.com:8443/"),
            named("door.example.com", "https://door.example.com:8443")
        );
        assert_eq!(
            site("https://door.example.com:443"),
            named("door.example.com", "https://door.example.com")
        );
        assert_eq!(
            site("http://localhost:5173/door.html"),
            named("localhost", "http://localhost:5173")
        );
        for refused in [
            "http://door.example.com/",
            "https://192.0.2.20/door.html",
            "https://[::1]/door.html",
            "https://user@door.example.com/",
            "https://door.example.com:0/",
            "https://door.example.com:port/",
            "https://-door.example.com/",
            "https:///door.html",
            "ftp://door.example.com/",
            "door.example.com",
        ] {
            assert_eq!(site(refused), None, "{refused}");
        }
    }

    #[test]
    fn a_pairing_block_and_an_assertion_read_back_and_refuse_any_other_bytes() {
        let block = PairBlock {
            point: point(9),
            credential_id: vec![1, 2, 3],
        };
        let bytes = block.encode().unwrap();
        assert_eq!(bytes[0], PAIR_TAG);
        // The browser's side writes the same bytes (its own wire test holds this vector).
        assert_eq!(
            hex(&bytes),
            format!(
                "033059301306072a8648ce3d020106082a8648ce3d03010703420004{}0003010203",
                "09".repeat(64)
            )
        );
        assert_eq!(PairBlock::decode(&bytes), Some(block.clone()));
        assert_eq!(PairBlock::decode(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(PairBlock::decode(&longer), None);
        let mut attestation = bytes;
        attestation[0] = 1;
        assert_eq!(PairBlock::decode(&attestation), None);
        let empty = PairBlock {
            credential_id: Vec::new(),
            ..block.clone()
        };
        assert_eq!(empty.encode(), None);
        let long = PairBlock {
            credential_id: vec![0; CREDENTIAL_ID_MAX + 1],
            ..block
        };
        assert_eq!(long.encode(), None);

        let assertion = Assertion {
            point: point(8),
            auth_data: vec![5; AUTH_DATA_MIN],
            client_data: b"{}".to_vec(),
            signature: vec![6; 70],
        };
        let mut no_point = assertion.clone();
        no_point.point[0] = 2;
        assert_eq!(no_point.encode(), None);
        let bytes = assertion.encode().unwrap();
        assert_eq!(
            hex(&bytes),
            format!(
                "04{}0025{}00027b7d46{}",
                "08".repeat(64),
                "05".repeat(37),
                "06".repeat(70)
            )
        );
        assert_eq!(Assertion::decode(&bytes), Some(assertion.clone()));
        assert_eq!(Assertion::decode(&bytes[..bytes.len() - 1]), None);
        let mut longer = bytes;
        longer.push(0);
        assert_eq!(Assertion::decode(&longer), None);
        let short = Assertion {
            auth_data: vec![5; AUTH_DATA_MIN - 1],
            ..assertion.clone()
        };
        assert_eq!(short.encode(), None);
        // The largest assertion fits the door's hello frame beside the answer's other fields.
        let largest = Assertion {
            point: point(1),
            auth_data: vec![0; AUTH_DATA_MAX],
            client_data: vec![0; CLIENT_DATA_MAX],
            signature: vec![0; 72],
        };
        assert!(largest.encode().unwrap().len() + 200 < crate::door::FRAME_MAX);
    }

    #[test]
    fn a_challenge_is_written_as_webauthn_writes_it() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(base64url(&[0u8; 32]).len(), 43);
        assert_eq!(
            client_data_head("abc", "https://door.example.com"),
            br#"{"type":"webauthn.get","challenge":"abc","origin":"https://door.example.com""#
        );
    }

    #[test]
    fn a_row_keeps_public_values_and_prints_neither_key_nor_credential() {
        let site = Site::of_page("https://door.example.com/door.html").unwrap();
        let block = PairBlock {
            point: point(3),
            credential_id: vec![0xaa, 0xbb],
        };
        let row = Passkey::new(&block, &site, false);
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("verify"), "{json}");
        assert!(json.contains(r#""algorithm":"es256""#), "{json}");
        assert_eq!(serde_json::from_str::<Passkey>(&json).unwrap(), row);
        let rule = row.rule().unwrap();
        assert_eq!(rule.point, point(3));
        assert!(!rule.verify);
        let shown = format!("{row:?} {rule:?} {block:?}");
        assert!(
            !shown.contains("aabb") && !shown.contains(&hex(&point(3))),
            "{shown}"
        );
        // A stored key that is not a point, or a site that would not write into client data as itself, has no rule.
        let mut bad = row.clone();
        bad.public_key = "00".repeat(65);
        assert!(bad.rule().is_none());
        let mut quoted = row;
        quoted.origin = "https://door.example.com\"".to_string();
        assert!(quoted.rule().is_none());
        assert!(serde_json::from_str::<Passkey>(
            r#"{"credential_id":"aa","public_key":"04","algorithm":"rs256","rp_id":"a","origin":"b"}"#
        )
        .is_err());
    }

    #[cfg(feature = "attest")]
    mod signed {
        use super::super::*;
        use crate::PeerId;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        const ORIGIN: &str = "https://door.example.com";

        struct Soft {
            key: EcdsaKeyPair,
            rng: SystemRandom,
        }

        impl Soft {
            fn new() -> Soft {
                let rng = SystemRandom::new();
                let pkcs8 =
                    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
                let key =
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                        .unwrap();
                Soft { key, rng }
            }

            fn rule(&self, verify: bool) -> Rule {
                Rule {
                    point: self.key.public_key().as_ref().try_into().unwrap(),
                    rp_id: "door.example.com".to_string(),
                    origin: ORIGIN.to_string(),
                    verify,
                }
            }

            /// An assertion over `client_data` for the site `rp_id`, with `flags`.
            fn assert(&self, rp_id: &str, flags: u8, client_data: &[u8]) -> Assertion {
                let digest = |bytes: &[u8]| {
                    ring::digest::digest(&ring::digest::SHA256, bytes)
                        .as_ref()
                        .to_vec()
                };
                let mut auth_data = digest(rp_id.as_bytes());
                auth_data.push(flags);
                auth_data.extend_from_slice(&[0, 0, 0, 0]);
                let mut signed = auth_data.clone();
                signed.extend_from_slice(&digest(client_data));
                Assertion {
                    point: self.key.public_key().as_ref().try_into().unwrap(),
                    auth_data,
                    client_data: client_data.to_vec(),
                    signature: self.key.sign(&self.rng, &signed).unwrap().as_ref().to_vec(),
                }
            }

            fn for_statement(&self, statement: &[u8], flags: u8) -> Assertion {
                self.assert("door.example.com", flags, &client_data(statement, ORIGIN))
            }
        }

        fn client_data(statement: &[u8], origin: &str) -> Vec<u8> {
            let mut out = client_data_head(&base64url(&challenge_of(statement)), origin);
            out.extend_from_slice(br#","crossOrigin":false}"#);
            out
        }

        #[test]
        fn an_assertion_proves_one_key_for_one_statement_from_one_page() {
            let soft = Soft::new();
            let rule = soft.rule(false);
            let good = soft.for_statement(b"hello one", flag::PRESENT);
            assert_eq!(verify(&rule, b"hello one", &good), Ok(flag::PRESENT));
            // The assertion survives the wire.
            let wired = Assertion::decode(&good.encode().unwrap()).unwrap();
            assert_eq!(verify(&rule, b"hello one", &wired), Ok(flag::PRESENT));

            // Replayed for another hello.
            assert_eq!(verify(&rule, b"hello two", &good), Err(Refused::ClientData));
            // Another row's key: the assertion carries its own, and it is not that row's.
            let other = Soft::new().rule(false);
            assert_eq!(verify(&other, b"hello one", &good), Err(Refused::Key));
            // The key swapped inside the assertion for one that hashes to the id asked for.
            let mut swapped = good.clone();
            swapped.point = other.point;
            assert_eq!(
                proves(&peer_of(&other.point), b"hello one", &swapped),
                Err(Refused::Signature)
            );
            // With no row in hand the proof still stands alone, for its own key and no other id.
            let id = peer_of(&rule.point);
            assert_eq!(proves(&id, b"hello one", &good), Ok(flag::PRESENT));
            assert_eq!(
                proves(&PeerId::from_bytes([3; 32]), b"hello one", &good),
                Err(Refused::Key)
            );
            assert_eq!(proves(&id, b"hello two", &good), Err(Refused::ClientData));
            // A row bound to another page of the same site, and to another site.
            let mut moved = rule.clone();
            moved.origin = "https://door.example.com:8443".to_string();
            assert_eq!(
                verify(&moved, b"hello one", &good),
                Err(Refused::ClientData)
            );
            let mut elsewhere = rule.clone();
            elsewhere.rp_id = "example.com".to_string();
            assert_eq!(verify(&elsewhere, b"hello one", &good), Err(Refused::Site));
            // Any changed byte of what was signed.
            let mut flipped = good.clone();
            flipped.auth_data[36] ^= 1;
            assert_eq!(
                verify(&rule, b"hello one", &flipped),
                Err(Refused::Signature)
            );
            let mut cut = good;
            cut.signature.truncate(7);
            assert_eq!(verify(&rule, b"hello one", &cut), Err(Refused::Shape));
        }

        #[test]
        fn the_user_must_be_present_and_verified_when_the_row_asks() {
            let soft = Soft::new();
            let absent = soft.for_statement(b"s", 0);
            assert_eq!(
                verify(&soft.rule(false), b"s", &absent),
                Err(Refused::Presence)
            );
            let touched = soft.for_statement(b"s", flag::PRESENT | flag::BACKED_UP);
            assert_eq!(
                verify(&soft.rule(false), b"s", &touched),
                Ok(flag::PRESENT | flag::BACKED_UP)
            );
            assert_eq!(
                verify(&soft.rule(true), b"s", &touched),
                Err(Refused::Verification)
            );
            let verified = soft.for_statement(b"s", flag::PRESENT | flag::VERIFIED);
            assert!(verify(&soft.rule(true), b"s", &verified).is_ok());
        }

        #[test]
        fn the_client_data_is_an_assertions_from_the_rows_page_and_nothing_else() {
            let soft = Soft::new();
            let rule = soft.rule(false);
            let challenge = base64url(&challenge_of(b"s"));
            let with = |client_data: String| {
                let made = soft.assert("door.example.com", flag::PRESENT, client_data.as_bytes());
                verify(&rule, b"s", &made)
            };
            // What a browser writes, with and without later members.
            let head = String::from_utf8(client_data_head(&challenge, ORIGIN)).unwrap();
            assert!(with(format!("{head}}}")).is_ok());
            assert!(with(format!(r#"{head},"crossOrigin":false,"other":"x"}}"#)).is_ok());
            for (why, refused) in [
                (
                    "a registration's client data",
                    head.replace("webauthn.get", "webauthn.create"),
                ),
                (
                    "an origin that only begins as the row's",
                    head.replace(ORIGIN, "https://door.example.com.evil.example") + "}",
                ),
                (
                    "the members in another order",
                    format!(
                        r#"{{"challenge":"{challenge}","type":"webauthn.get","origin":"{ORIGIN}"}}"#
                    ),
                ),
                ("nothing after the origin", head.clone()),
                ("text after the origin", format!("{head}x}}")),
                // An assertion made inside another site's frame is not the row's page.
                (
                    "an assertion made in a cross-origin frame",
                    format!(r#"{head},"crossOrigin":true}}"#),
                ),
                (
                    "an assertion that names a top origin",
                    format!(r#"{head},"crossOrigin":false,"topOrigin":"https://evil.example"}}"#),
                ),
            ] {
                assert_eq!(with(refused), Err(Refused::ClientData), "{why}");
            }
        }

        #[test]
        fn a_passkey_rows_id_is_its_keys_hash() {
            let soft = Soft::new();
            let point = soft.rule(false).point;
            let id = peer_of(&point);
            assert_eq!(
                id.as_bytes().as_slice(),
                ring::digest::digest(&ring::digest::SHA256, &point).as_ref()
            );
            assert_ne!(peer_of(&Soft::new().rule(false).point), id);
        }
    }
}
