//! The identity of one paired key.

use std::fmt;
use std::str::FromStr;

/// 32 bytes naming one paired key: an Ed25519 public key. Every carrier and door proves this identity its own way
/// (a TLS handshake, a signed challenge); the paired list is keyed by its lowercase hex.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId([u8; 32]);

impl PeerId {
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        PeerId(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// A short public tag that tells this key from another on one network: its first four bytes in hex, the same
    /// four its `Debug` prints. A discovery record carries it so a paired client can pick its own gateway out of a
    /// browse. It proves nothing: the dial proves the key.
    pub fn tag(&self) -> String {
        crate::hex::hex(&self.0[..TAG_BYTES])
    }
}

/// How many of a key's bytes [`PeerId::tag`] spells.
pub const TAG_BYTES: usize = 4;

/// Whether `text` has a tag's shape: eight lowercase hex characters.
pub fn tag_ok(text: &str) -> bool {
    text.len() == TAG_BYTES * 2 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl AsRef<[u8]> for PeerId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Lowercase hex, 64 characters: the form the paired list stores.
impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::hex::hex(&self.0))
    }
}

/// The first four bytes only: enough to tell two keys apart in a test failure, never a whole key in a log.
impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({}..)", crate::hex::hex(&self.0[..4]))
    }
}

/// A [`PeerId`] that is not 64 hex characters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdError;

impl fmt::Display for PeerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a peer id is 64 hex characters")
    }
}

impl std::error::Error for PeerIdError {}

impl FromStr for PeerId {
    type Err = PeerIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bytes = crate::hex::unhex(text).ok_or(PeerIdError)?;
        <[u8; 32]>::try_from(bytes)
            .map(PeerId)
            .map_err(|_| PeerIdError)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_peer_id_round_trips_as_lowercase_hex() {
        let id = PeerId::from_bytes([0xAB; 32]);
        let text = id.to_string();
        assert_eq!(text, "ab".repeat(32));
        assert_eq!(text.parse::<PeerId>(), Ok(id));
        assert_eq!("AB".repeat(32).parse::<PeerId>(), Ok(id));
        assert_eq!(id.as_ref(), &[0xAB; 32][..]);
    }

    #[test]
    fn a_tag_is_the_keys_first_four_bytes_and_nothing_longer() {
        let mut bytes = [0x11; 32];
        bytes[..4].copy_from_slice(&[0xAB, 0xCD, 0x01, 0x9f]);
        let tag = PeerId::from_bytes(bytes).tag();
        assert_eq!(tag, "abcd019f");
        assert!(tag_ok(&tag));
        for bad in [
            "",
            "abcd019",
            "abcd019ff",
            "ABCD019F",
            "abcd019g",
            "abcd 19f",
        ] {
            assert!(!tag_ok(bad), "{bad:?}");
        }
    }

    #[test]
    fn a_short_long_or_odd_id_is_refused() {
        for bad in [
            "",
            "ab",
            &"ab".repeat(31),
            &"ab".repeat(33),
            &"zz".repeat(32),
        ] {
            assert_eq!(bad.parse::<PeerId>(), Err(PeerIdError), "{bad:?}");
        }
    }

    #[test]
    fn debug_never_prints_the_whole_key() {
        let shown = format!("{:?}", PeerId::from_bytes([0xCD; 32]));
        assert_eq!(shown, "PeerId(cdcdcdcd..)");
    }
}
