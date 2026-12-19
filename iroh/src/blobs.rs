//! One asset pack moved between two paired machines over iroh-blobs, behind
//! `[reach] blobs = false`.
//!
//! - **The ALPN** is `vulpine/blobs/1`: iroh-blobs' own request protocol (BLAKE3-verified ranges, bao outboards) served
//!   under a vulpine name, so the accept rule ([`crate::helper::Gate`]) admits it exactly as every other ALPN: a paired
//!   row whose grants name `blobs` ([`crate::roles`]: client rows, never by default, never delegated); a paired row
//!   without it is closed with `ROLE`, an unpaired key with `UNPAIRED`, both before the provider reads a byte. Unserved
//!   (`blobs = false`, the rollback), the ALPN is refused at the handshake. The provider answers gets only: iroh-blobs
//!   0.103.1 keeps push requests disabled by default (0.103.0, which did not, is yanked).
//! - **Share** ([`Provider::share`]): the helper's store (`<reach state>/blobs/store/`, never the repo) copies every
//!   regular file of one pack folder in, adds a small manifest (`.vulpine-pack.json`: the label, the file count, the
//!   bytes), and keeps the collection under the tag `vulpine-pack/<label>`. The ticket is iroh-blobs' `BlobTicket`
//!   (the root hash and the provider's address), printed once on stdout and never logged.
//! - **Fetch** ([`fetch`]): the ticket's provider must be this client's paired gateway. First the collection, its
//!   manifest and one size proof per file (the last chunk) are fetched, so `blobs_max_bytes` is checked against
//!   verified sizes before a payload byte; then the rest. Verified chunks land in a per-pack store
//!   (`<reach state>/blobs/fetch/<root>/`), so a cut transfer resumes: the next fetch asks only for what is missing.
//!   The files are exported into a staging folder beside the target, each re-hashed with BLAKE3 against the
//!   collection, renamed into place, and a hash receipt (JSON: label, root, files, bytes, seconds) is written beside the
//!   pack; then the per-pack store is removed.
//!
//! **The `blobs` cargo feature** (on by default, so the host program binary always has it): the iroh-blobs half (the
//! provider, the handler, tickets and `fetch`) lives in `blobs_transfer.rs` and builds only with it. A library user
//! that moves no packs (the phone core) turns default features off and keeps iroh-blobs out of its graph; there
//! [`Provider::open`] refuses, so `[reach] blobs = true` stops the helper at start instead of serving nothing.
//!
//! Nothing here is on the turn path. Labels and counts only in logs; a ticket carries an address, so it goes to stdout
//! only.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(feature = "blobs")]
#[path = "blobs_transfer.rs"]
mod transfer;
#[cfg(feature = "blobs")]
pub use transfer::{
    fetch, fetch_progress, ticket, BlobsHandler, FetchPlan, FetchProgress, Provider,
};
/// The `models` share preset (the gateway's models root, only what the manifest lists).
#[path = "blobs_models.rs"]
pub mod models;
#[cfg(feature = "blobs")]
#[path = "blobs_path.rs"]
mod path;
#[cfg(feature = "blobs")]
pub use path::class_of as address_class;

#[cfg(not(feature = "blobs"))]
#[path = "blobs_off.rs"]
mod off;
#[cfg(not(feature = "blobs"))]
pub use off::{ticket, BlobsHandler, Provider};

/// The asset-pack ALPN: iroh-blobs' request protocol under a vulpine name, one per protocol.
pub use reach_core::alpn::BLOBS_ALPN;
/// The manifest entry every pack carries (never exported into the pack folder).
pub const PACK_MANIFEST: &str = ".vulpine-pack.json";
/// `blobs_max_bytes` when unset: 1 GiB, a voice or avatar pack; a model file needs the operator's ok and a raised cap.
pub const DEFAULT_MAX_BYTES: u64 = 1 << 30;
/// The most `blobs_max_bytes` may be set to (64 GiB).
pub const MAX_BYTES_CAP: u64 = 64 << 30;
/// The most bytes a pack's manifest may be. It counts against `blobs_max_bytes`.
pub const MAX_MANIFEST: u64 = 1 << 20;
/// The most files one pack may hold.
pub const MAX_FILES: usize = 4096;
/// The close code a fetch ends its connection with (done, or cut by the caller).
pub const FETCH_DONE: u32 = 0;

/// `[reach] blobs` and `blobs_max_bytes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlobsOptions {
    pub enabled: bool,
    pub max_bytes: u64,
}

impl Default for BlobsOptions {
    fn default() -> Self {
        BlobsOptions {
            enabled: false,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }
}

/// Why a share or a fetch did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobsError {
    /// Refused before anything moved (a label, a path, a cap, a ticket from elsewhere).
    Refused(String),
    /// The provider closed the connection with this code (the gate: `UNPAIRED`, `ROLE`, `CUSTODY`).
    Closed(u32),
    /// The transfer failed or was cut; verified chunks stay in the per-pack store for the next fetch.
    Transfer(String),
    /// A file's bytes do not hash to what the collection names (a tampered or corrupt blob).
    Verify(String),
    /// The store or the file system failed.
    Io(String),
}

impl std::fmt::Display for BlobsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BlobsError::Refused(why) => write!(f, "refused: {why}"),
            BlobsError::Closed(code) => write!(
                f,
                "the provider closed the connection ({})",
                close_word(*code)
            ),
            BlobsError::Transfer(why) => write!(f, "transfer: {why}"),
            BlobsError::Verify(why) => write!(f, "verify: {why}"),
            BlobsError::Io(why) => write!(f, "store: {why}"),
        }
    }
}

impl std::error::Error for BlobsError {}

fn close_word(code: u32) -> &'static str {
    match code {
        crate::helper::UNPAIRED => "unpaired",
        crate::helper::REVOKED => "revoked",
        crate::helper::ROLE => "no blobs grant",
        crate::helper::CUSTODY => "attestation needed",
        _ => "closed",
    }
}

/// A pack label: 1 to 64 of `A-Z a-z 0-9 . _ -`, not starting with a dot.
pub fn label_ok(label: &str) -> bool {
    (1..=64).contains(&label.len())
        && !label.starts_with('.')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// A file name inside a pack: relative, `/`-separated, no empty, `.` or `..` part, no NUL, backslash, control or
/// bidi character, at most 1024 bytes. Checked on share and again on fetch (a provider's names are never trusted).
pub fn name_ok(name: &str) -> bool {
    name.len() <= 1024
        && !name.contains(['\0', '\\'])
        && !name.chars().any(|c| c.is_control() || is_bidi(c))
        && name
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

/// What `share` made: the collection's root hash, its files (the manifest not counted) and their bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shared {
    pub label: String,
    pub root: String,
    pub files: usize,
    pub bytes: u64,
}

/// One exported file in a receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptFile {
    pub name: String,
    pub bytes: u64,
    pub blake3: String,
}

/// The hash receipt `fetch` writes beside the pack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub schema: String,
    pub label: String,
    pub root: String,
    pub files: Vec<ReceiptFile>,
    /// The pack's bytes (the manifest not counted).
    pub bytes: u64,
    pub seconds: f64,
    /// Payload bytes this fetch read from the provider.
    pub transferred_bytes: u64,
    /// Payload bytes already verified in the per-pack store when this fetch began (a resumed transfer).
    pub resumed_bytes: u64,
    /// The path the transfer traveled (absent in a receipt written before it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathReceipt>,
}

/// Which path one fetch traveled. Kinds, a class and counts only: never an address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PathReceipt {
    /// The path iroh had selected when the transfer ended: `direct`, `relay`, `custom` or `none`.
    pub kind: String,
    /// A direct path's address class (`lan`, `loopback`, `link-local`, `cgnat`, `ipv6`, `public`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<String>,
    /// Which of the dialed direct addresses carried a direct path, counted from 1 (`gateway.json`'s `direct` first,
    /// then the ticket's), when it was one of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<usize>,
    /// How many direct addresses the dial was given.
    pub hints: usize,
    /// The selected path's round-trip time when the transfer ended, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// UDP bytes received over direct paths during the connection.
    pub direct_bytes: u64,
    /// UDP bytes received over relay paths during the connection.
    pub relay_bytes: u64,
    /// True when a direct path was selected at any point.
    pub direct_selected: bool,
    /// True when path events were dropped (the byte counts may then be short).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lagged: bool,
}

impl PathReceipt {
    /// One line for the fetch's last stderr line: `direct (lan, address 1 of 4), rtt 2.1 ms, 99% of bytes direct`.
    pub fn summary(&self) -> String {
        let mut out = self.kind.clone();
        let mut detail = Vec::new();
        if let Some(class) = &self.class {
            detail.push(class.clone());
        }
        if let Some(hint) = self.hint {
            detail.push(format!("address {hint} of {}", self.hints));
        } else if self.kind != "direct" {
            detail.push(format!("{} direct address(es) dialed", self.hints));
        }
        if !detail.is_empty() {
            out.push_str(&format!(" ({})", detail.join(", ")));
        }
        if let Some(rtt) = self.rtt_ms.filter(|rtt| rtt.is_finite() && *rtt >= 0.0) {
            out.push_str(&format!(", rtt {rtt:.1} ms"));
        }
        let total = u128::from(self.direct_bytes) + u128::from(self.relay_bytes);
        if total > 0 {
            let share = (self.direct_bytes as f64 * 100.0 / total as f64).round();
            out.push_str(&format!(", {share}% of bytes direct"));
        }
        out
    }
}

/// Where `fetch` writes the receipt for a pack exported to `into`: `<into>.blobs-receipt.json`, beside it.
pub fn receipt_path(into: &Path) -> PathBuf {
    let mut name = into.file_name().unwrap_or_default().to_os_string();
    name.push(".blobs-receipt.json");
    into.with_file_name(name)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_names_are_plain() {
        assert!(label_ok("voice-alpha_1.2"));
        for bad in ["", ".hidden", "a b", "a/b", &"x".repeat(65)] {
            assert!(!label_ok(bad), "{bad:?}");
        }
        assert!(name_ok("voice/alpha.bin"));
        for bad in ["", "/abs", "a//b", "../up", "a/./b", "a\\b", "a\0b"] {
            assert!(!name_ok(bad), "{bad:?}");
        }
    }

    /// A build without the `blobs` feature (the phone core's) opens no provider and mints no ticket.
    #[cfg(not(feature = "blobs"))]
    #[tokio::test]
    async fn without_the_feature_open_and_ticket_refuse() {
        let dir = Provider::dir_in(Path::new("state"));
        assert_eq!(dir, PathBuf::from("state/blobs/store"));
        match Provider::open(&dir, DEFAULT_MAX_BYTES).await {
            Err(BlobsError::Refused(why)) => assert!(why.contains("`blobs` feature"), "{why}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(!dir.exists(), "nothing is created");
        let addr = iroh::EndpointAddr::new(iroh::SecretKey::generate().public());
        assert!(matches!(ticket(addr, "root"), Err(BlobsError::Refused(_))));
    }

    #[test]
    fn the_path_summary_names_kind_class_and_share() {
        let mut path = PathReceipt {
            kind: "direct".into(),
            class: Some("lan".into()),
            hint: Some(1),
            hints: 4,
            rtt_ms: Some(2.06),
            direct_bytes: 99,
            relay_bytes: 1,
            direct_selected: true,
            lagged: false,
        };
        assert_eq!(
            path.summary(),
            "direct (lan, address 1 of 4), rtt 2.1 ms, 99% of bytes direct"
        );
        path.kind = "relay".into();
        path.class = None;
        path.hint = None;
        path.direct_bytes = 0;
        assert_eq!(
            path.summary(),
            "relay (4 direct address(es) dialed), rtt 2.1 ms, 0% of bytes direct"
        );
        let old: Receipt = serde_json::from_str(
            r#"{"schema":"s","label":"l","root":"r","files":[],"bytes":0,"seconds":0.0,"transferred_bytes":0,"resumed_bytes":0}"#,
        )
        .unwrap();
        assert!(
            old.path.is_none(),
            "a receipt from an older helper still reads"
        );
    }

    #[test]
    fn the_receipt_sits_beside_the_pack() {
        assert_eq!(
            receipt_path(Path::new("packs/voice-alpha")),
            PathBuf::from("packs/voice-alpha.blobs-receipt.json")
        );
    }
}
