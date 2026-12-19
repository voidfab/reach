//! The TXT half of the `_vulpine._tcp` record: a closed set of keys, each value short and plain. What a gateway puts
//! here every device on the network can read, so [`TxtRecord::build`] refuses anything shaped like a secret (a key, a
//! bearer string, an invitation) or an address, and any key outside [`KEYS`]. Bonjour itself still shows the host's
//! name and addresses in the SRV and A records; this record adds a short random gateway id, the protocol version,
//! whether the gateway takes pairing requests and, when a device on the network can reach it, the gateway's WebSocket
//! port (`ws`), and nothing else.

use std::fmt;

/// The keys a vulpine TXT record may carry.
pub const KEYS: [&str; 5] = ["txtvers", "id", "proto", "pair", WS_KEY];
/// The gateway's WebSocket port on the home network: one decimal port number. Absent when the gateway
/// listens on loopback only, so a client is never sent to a port that refuses it.
pub const WS_KEY: &str = "ws";
/// This record's version (`txtvers`).
pub const TXT_VERSION: &str = "1";
/// A value's bound (bytes). DNS-SD allows 255 per string; ours stay short so a secret never fits by accident.
pub const VALUE_MAX: usize = 32;
/// A gateway id's length: base32 letters and digits (`a`-`z`, `2`-`7`), about 50 random bits.
pub const GATEWAY_ID_LEN: usize = 10;

/// Why a TXT record was refused at build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxtError {
    /// A key outside [`KEYS`].
    UnknownKey(String),
    /// A key given twice.
    Duplicate(String),
    /// A value longer than [`VALUE_MAX`], empty, or with a character outside printable ASCII.
    Shape(String),
    /// A value that looks like a secret: a token prefix, a long token-like run, a long hex run, an invitation.
    SecretShaped(String),
    /// A value that looks like an address: an IPv4 or IPv6 literal, a `.local` name, a URL.
    AddressShaped(String),
}

impl fmt::Display for TxtError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TxtError::UnknownKey(key) => {
                write!(f, "the TXT key {key:?} is not one vulpine advertises")
            }
            TxtError::Duplicate(key) => write!(f, "the TXT key {key:?} is given twice"),
            TxtError::Shape(key) => write!(
                f,
                "the TXT value of {key:?} is empty, too long or not plain text"
            ),
            TxtError::SecretShaped(key) => {
                write!(
                    f,
                    "the TXT value of {key:?} looks like a secret; nothing secret is advertised"
                )
            }
            TxtError::AddressShaped(key) => {
                write!(
                    f,
                    "the TXT value of {key:?} looks like an address; addresses are Bonjour's own"
                )
            }
        }
    }
}

impl std::error::Error for TxtError {}

/// A built record: the pairs in order, every one checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxtRecord {
    pairs: Vec<(String, String)>,
}

impl TxtRecord {
    /// Check every pair and keep them in order; the first pair that fails refuses the whole record.
    pub fn build(pairs: &[(&str, &str)]) -> Result<Self, TxtError> {
        let mut kept: Vec<(String, String)> = Vec::with_capacity(pairs.len());
        for (key, value) in pairs {
            if !KEYS.contains(key) {
                return Err(TxtError::UnknownKey((*key).to_string()));
            }
            if kept.iter().any(|(k, _)| k == key) {
                return Err(TxtError::Duplicate((*key).to_string()));
            }
            if value.is_empty()
                || value.len() > VALUE_MAX
                || !value.bytes().all(|b| b.is_ascii_graphic())
            {
                return Err(TxtError::Shape((*key).to_string()));
            }
            if secret_shaped(value) {
                return Err(TxtError::SecretShaped((*key).to_string()));
            }
            if address_shaped(value) {
                return Err(TxtError::AddressShaped((*key).to_string()));
            }
            kept.push(((*key).to_string(), (*value).to_string()));
        }
        Ok(Self { pairs: kept })
    }

    pub fn pairs(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// This record with one more pair, checked as [`TxtRecord::build`] checks every pair.
    pub fn with(&self, key: &str, value: &str) -> Result<Self, TxtError> {
        let mut pairs: Vec<(&str, &str)> = self
            .pairs
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        pairs.push((key, value));
        Self::build(&pairs)
    }

    /// The DNS TXT rdata: each `key=value` behind its one length byte.
    pub fn to_rdata(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in &self.pairs {
            let item = format!("{key}={value}");
            // VALUE_MAX and the closed keys keep every item far below 255 bytes.
            out.push(u8::try_from(item.len()).unwrap_or(u8::MAX));
            out.extend_from_slice(item.as_bytes());
        }
        out
    }
}

/// Read TXT rdata back into pairs (a reader is lenient: a malformed string is skipped, a key without `=` reads as an
/// empty value, at most 32 strings).
pub fn parse_rdata(rdata: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut at = 0usize;
    while at < rdata.len() && pairs.len() < 32 {
        let len = usize::from(rdata[at]);
        let start = at + 1;
        let end = start + len;
        if end > rdata.len() {
            break;
        }
        if let Ok(text) = std::str::from_utf8(&rdata[start..end]) {
            let (key, value) = text.split_once('=').unwrap_or((text, ""));
            if !key.is_empty() {
                pairs.push((key.to_ascii_lowercase(), value.to_string()));
            }
        }
        at = end;
    }
    pairs
}

/// The WebSocket port a resolved record names (`ws`): one port number, 1 to 65535, written without a sign or a
/// leading zero. Anything else reads as no port; the record's other values are still read.
pub fn ws_port_of(pairs: &[(String, String)]) -> Option<u16> {
    let value = pairs
        .iter()
        .find(|(key, _)| key == WS_KEY)
        .map(|(_, value)| value.as_str())?;
    if value.is_empty() || value.starts_with('0') || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Short or non-standard secret prefixes refused even when truncated below a token's usual length.
const TRUNCATED_SECRET_PREFIXES: [&str; 9] = [
    "sk-",
    "sk_",
    "pk_",
    "github_pat_",
    "xox",
    "akia",
    "aiza",
    "eyj",
    "-----begin",
];

fn has_truncated_github_prefix(lower: &str) -> bool {
    matches!(
        lower.as_bytes(),
        [b'g', b'h', b'p' | b'o' | b'u' | b's' | b'r', b'_', ..]
    )
}

/// Words that, followed by `=` or `:`, name a secret whatever value follows (`password=...`, `token: ...`).
const SECRET_KEYS: [&str; 10] = [
    "api_key",
    "api-key",
    "apikey",
    "access_token",
    "client_secret",
    "private_key",
    "password",
    "passwd",
    "secret",
    "token",
];

/// A secret's name followed by `=` or `:` and at least one more character.
fn names_a_secret(lower: &str) -> bool {
    SECRET_KEYS.iter().any(|key| {
        lower.match_indices(key).any(|(at, _)| {
            let rest = lower[at + key.len()..].trim_start();
            rest.len() > 1 && (rest.starts_with('=') || rest.starts_with(':'))
        })
    }) || lower.starts_with("authorization")
        && lower["authorization".len()..]
            .trim_start()
            .starts_with(['=', ':'])
}

/// A URL with user info (`scheme://user:pass@host`).
fn has_user_info(value: &str) -> bool {
    value.split_once("://").is_some_and(|(_, rest)| {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        authority.split_once('@').is_some_and(|(info, _)| {
            info.split_once(':')
                .is_some_and(|(u, p)| !u.is_empty() && !p.is_empty())
        })
    })
}

/// True for a value that looks like a secret.
pub fn secret_shaped(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if names_a_secret(&lower)
        || has_user_info(value)
        || lower.starts_with("bearer ")
        || lower.starts_with("basic ")
        || lower.contains("private key-----")
        || lower.contains("vulpine-reach:")
        || has_truncated_github_prefix(&lower)
        || TRUNCATED_SECRET_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
    {
        return true;
    }
    let longest = |pred: fn(u8) -> bool| {
        value
            .bytes()
            .fold((0usize, 0usize), |(run, best), b| {
                let run = if pred(b) { run + 1 } else { 0 };
                (run, best.max(run))
            })
            .1
    };
    // A long run of token characters, or of hex digits, is a key or a digest whatever its name.
    longest(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')) >= 20
        || longest(|b| b.is_ascii_hexdigit()) >= 16
}

/// True for a value that looks like an address.
pub fn address_shaped(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    let stripped = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once(']').map_or(value, |(inner, _)| inner)
    } else if value.matches(':').count() == 1 {
        value.split_once(':').map_or(value, |(host, port)| {
            if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
                host
            } else {
                value
            }
        })
    } else {
        value
    };
    let dotted_quad = stripped.split('.').count() == 4
        && stripped
            .split('.')
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let stripped_zone = stripped.split_once('%').map_or(stripped, |(addr, _)| addr);
    let ipv6 = stripped_zone.matches(':').count() >= 2
        && stripped_zone
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.');
    dotted_quad
        || ipv6
        || lower.contains("://")
        || lower.ends_with(".local")
        || lower.ends_with(".local.")
}

/// A gateway id's shape: [`GATEWAY_ID_LEN`] base32 characters.
pub fn gateway_id_ok(id: &str) -> bool {
    id.len() == GATEWAY_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// What a vulpine gateway advertises.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceTxt {
    /// The short random id the gateway keeps in its state folder (never a key or a name).
    pub gateway_id: String,
    /// The frontend protocol version it speaks.
    pub protocol_version: u32,
    /// It takes pairing requests now (its pairing door is open).
    pub pairing: bool,
}

impl ServiceTxt {
    /// The record, checked.
    pub fn record(&self) -> Result<TxtRecord, TxtError> {
        if !gateway_id_ok(&self.gateway_id) {
            return Err(TxtError::Shape("id".to_string()));
        }
        let proto = self.protocol_version.to_string();
        TxtRecord::build(&[
            ("txtvers", TXT_VERSION),
            ("id", &self.gateway_id),
            ("proto", &proto),
            ("pair", if self.pairing { "1" } else { "0" }),
        ])
    }

    /// Read what a browse resolved (None: not a vulpine record this reader understands).
    pub fn from_pairs(pairs: &[(String, String)]) -> Option<Self> {
        let get = |key: &str| {
            pairs
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.as_str())
        };
        if get("txtvers") != Some(TXT_VERSION) {
            return None;
        }
        let gateway_id = get("id").filter(|id| gateway_id_ok(id))?.to_string();
        let protocol_version = get("proto")?.parse().ok()?;
        Some(Self {
            gateway_id,
            protocol_version,
            pairing: get("pair") == Some("1"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A TXT record with a secret-shaped value is refused at build, whatever key carries it.
    #[test]
    fn a_secret_shaped_value_is_refused_at_build() {
        for secret in [
            "sk-ant-api03-abcdef",
            "ghp_0123456789abcdef",
            "vulpine-reach:2:ab",
            "eyJhbGciOiJIUzI1NiJ9",
            "0123456789abcdef0123",
            "Zm9vYmFyYmF6cXV4cXV1eHh4",
        ] {
            assert_eq!(
                TxtRecord::build(&[("txtvers", "1"), ("id", secret)]),
                Err(TxtError::SecretShaped("id".into())),
                "{secret} must be refused"
            );
        }
        let txt = ServiceTxt {
            gateway_id: "abcdefgh23".into(),
            protocol_version: 5,
            pairing: true,
        };
        let record = txt.record().expect("the real record builds");
        assert_eq!(
            ServiceTxt::from_pairs(&parse_rdata(&record.to_rdata())),
            Some(txt)
        );
    }

    #[test]
    fn only_the_closed_keys_and_no_addresses_are_advertised() {
        assert_eq!(
            TxtRecord::build(&[("key", "x")]),
            Err(TxtError::UnknownKey("key".into()))
        );
        assert_eq!(
            TxtRecord::build(&[("name", "den")]),
            Err(TxtError::UnknownKey("name".into()))
        );
        assert_eq!(
            TxtRecord::build(&[("id", "a"), ("id", "b")]),
            Err(TxtError::Duplicate("id".into()))
        );
        let mdns = format!("gateway{}", ".local");
        for address in ["192.0.2.20", "fe80::1", mdns.as_str(), "https://relay"] {
            assert_eq!(
                TxtRecord::build(&[("id", address)]),
                Err(TxtError::AddressShaped("id".into())),
                "{address}"
            );
        }
        assert_eq!(
            TxtRecord::build(&[("id", "")]),
            Err(TxtError::Shape("id".into()))
        );
        assert_eq!(
            TxtRecord::build(&[("id", "a b")]),
            Err(TxtError::Shape("id".into()))
        );
        let bad_id = ServiceTxt {
            gateway_id: "UPPER".into(),
            protocol_version: 5,
            pairing: false,
        };
        assert_eq!(bad_id.record(), Err(TxtError::Shape("id".into())));
    }

    #[test]
    fn a_reader_skips_what_it_does_not_understand() {
        assert_eq!(
            parse_rdata(&[5, b'a', b'=', b'b']),
            Vec::<(String, String)>::new()
        );
        let rdata = [
            3, b'a', b'=', b'b', 9, b't', b'x', b't', b'v', b'e', b'r', b's', b'=', b'2',
        ];
        let pairs = parse_rdata(&rdata);
        assert_eq!(pairs[0], ("a".to_string(), "b".to_string()));
        assert_eq!(
            ServiceTxt::from_pairs(&pairs),
            None,
            "another txtvers is not read"
        );
    }

    #[test]
    fn canonical_secret_families_are_refused() {
        for secret in [
            concat!("ghp_", "9a8b7c6d5e4f3g2h1i0jKLMN"),
            concat!("sk-", "9a8b7c6d5e4f3g2h1i0j"),
            concat!("xai-", "9a8b7c6d5e4f3g2h1i0jKLMN"),
            concat!("gsk_", "9a8b7c6d5e4f3g2h1i0jKLMN"),
        ] {
            assert!(secret_shaped(secret), "{secret} must be secret_shaped");
            assert_eq!(
                TxtRecord::build(&[("txtvers", "1"), ("id", secret)]),
                Err(TxtError::SecretShaped("id".into())),
                "{secret} must be refused at build"
            );
        }
        let tg = concat!("123456789:", "AAH9a8b7c6d5e4f3g2h1i0jKLMNOPQRSTUV");
        assert!(secret_shaped(tg));
        assert!(!secret_shaped("abcdefgh23"));
    }

    /// The short secret shapes a general-purpose redactor used to catch for this check (a key-value pair, a URL's
    /// user info, an authorization header) are refused by the crate's own rule, so it needs no redactor crate.
    #[test]
    fn short_key_value_and_userinfo_secrets_are_refused() {
        for secret in [
            "password=abcd",
            "passwd:abcd",
            "api_key=x1y2",
            "access_token=abcd",
            "client_secret:abcd",
            "token=abcd",
            "a://u:p@h",
            "ws://me:pw@x",
            "authorization=abcd",
            "bearer abcd",
            "Basic dXNlcjpw",
            // Split so the source holds no armored-key literal (secret-shape).
            concat!("-----BEGIN RSA PRIVATE", " KEY-----"),
        ] {
            assert!(secret_shaped(secret), "{secret} must be secret_shaped");
        }
        for plain in [
            "abcdefgh23",
            "txtvers",
            "token",
            "pairing=1",
            "a://host",
            "x:y@z",
        ] {
            assert!(!secret_shaped(plain), "{plain} must not be secret_shaped");
        }
    }
}
