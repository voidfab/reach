//! The gateway keeps the fleet relay's allow-list current itself, behind `[reach]
//! relay_allowlist` (off by default).
//!
//! The relay admits only the keys on its list (defense in depth: the helper's accept rule is the authority). Without
//! this, the operator renders that list and copies it to the relay after each pairing. With the toggle
//! on, the helper does it: the keys it wants listed are its own EndpointId and every paired row's key, nothing else.
//!
//! The one rule that keeps it safe beside a hand-kept list: **it never deletes a key it did not add.** It remembers
//! the keys it added in `relay-allowlist.json` (its ledger, 0600); a key that leaves the paired list (a revoke) is
//! removed from the relay's list only when the ledger says this helper put it there. A key the operator listed by hand
//! stays.
//!
//! Where the list goes is a [`Sink`]:
//! - `local` ([`FileSink`]): `<state>/reach/relay-allowlist.txt`, the list the relay would pull (the
//!   recommended path: the relay host fetches it from the gateway over reach, so the gateway holds no cloud credential);
//! - `cloud` ([`CloudSink`]): a stub that refuses until its design is accepted (its test is ignored until then).
//!
//! Logs carry counts only, never a key.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::attest::{AttestMode, AttestPolicy};
use crate::pairing::{read_private, Store, StoreError};

/// Optional callback notified after a sync writes a change (counts only).
pub type SyncHook = Arc<dyn Fn(Outcome) + Send + Sync>;

/// The ledger of keys this helper added (`version: 1`, `added`).
pub const LEDGER_FILE: &str = "relay-allowlist.json";
/// The `local` sink's file: one lowercase hex EndpointId per line after a comment, the format the relay's `allowlist`
/// step reads.
pub const LIST_FILE: &str = "relay-allowlist.txt";
/// The comment line the rendered list opens with.
const HEADER: &str =
    "# The fleet iroh relay's allow-list, kept by vulpine-reach (relay_allowlist); one EndpointId per line.";

/// `[reach] relay_allowlist`: off (the default: today's manual command), local, or cloud.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    Local,
    Cloud,
}

impl Mode {
    pub fn from_word(word: &str) -> Option<Mode> {
        match word {
            "off" => Some(Mode::Off),
            "local" => Some(Mode::Local),
            "cloud" => Some(Mode::Cloud),
            _ => None,
        }
    }
}

/// Why a sync did not complete. Never carries a key.
#[derive(Debug)]
pub enum SyncError {
    Store(StoreError),
    /// The sink could not be read or written.
    Sink(String),
    /// The cloud write path is a stub until its design is accepted.
    NotAccepted,
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::Store(err) => write!(f, "relay allow-list: {err}"),
            SyncError::Sink(err) => write!(f, "relay allow-list: {err}"),
            SyncError::NotAccepted => f.write_str(
                "relay allow-list: the cloud write path is not on yet (its design is not accepted)",
            ),
        }
    }
}

impl std::error::Error for SyncError {}

impl From<StoreError> for SyncError {
    fn from(err: StoreError) -> Self {
        SyncError::Store(err)
    }
}

/// Where the relay's list lives: read what it holds, write what it should hold.
pub trait Sink {
    fn read(&self) -> Result<BTreeSet<String>, SyncError>;
    fn write(&self, ids: &BTreeSet<String>) -> Result<(), SyncError>;
}

/// `local`: a file in the reach folder (absent reads as empty).
#[derive(Debug, Clone)]
pub struct FileSink {
    pub path: PathBuf,
}

impl FileSink {
    pub fn in_store(store: &Store) -> Self {
        FileSink {
            path: store.dir().join(LIST_FILE),
        }
    }
}

impl Sink for FileSink {
    fn read(&self) -> Result<BTreeSet<String>, SyncError> {
        let Some(text) = read_private(&self.path)? else {
            return Ok(BTreeSet::new());
        };
        parse_list(&text).ok_or_else(|| SyncError::Sink("the list file is unreadable".to_string()))
    }

    fn write(&self, ids: &BTreeSet<String>) -> Result<(), SyncError> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if self.path.as_os_str().is_empty()
            || self.path.file_name().is_none()
            || self
                .path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(SyncError::Sink(
                "refusing unsafe allow-list path".to_string(),
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SyncError::Sink(
                    "refusing to overwrite non-regular or symlinked allow-list file".to_string(),
                ));
            }
        }
        let rand = crate::pairing::hex(&iroh::SecretKey::generate().to_bytes()[..4]);
        let name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("allowlist");
        let tmp = self
            .path
            .with_file_name(format!(".{name}.tmp.{}.{rand}", std::process::id()));
        let write = || -> std::io::Result<()> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(render(ids).as_bytes())?;
            file.sync_all()?;
            fs::rename(&tmp, &self.path)
        };
        write().map_err(|err| {
            let _ = fs::remove_file(&tmp);
            SyncError::Sink(err.to_string())
        })
    }
}

/// `cloud`: the stub. Its real body (the VM-side write, or the relay's pull) waits for its design to be accepted.
#[derive(Debug, Clone, Copy, Default)]
pub struct CloudSink;

impl Sink for CloudSink {
    fn read(&self) -> Result<BTreeSet<String>, SyncError> {
        Err(SyncError::NotAccepted)
    }

    fn write(&self, _ids: &BTreeSet<String>) -> Result<(), SyncError> {
        Err(SyncError::NotAccepted)
    }
}

/// The rendered list: the header, then one id per line.
pub fn render(ids: &BTreeSet<String>) -> String {
    let mut out = String::from(HEADER);
    out.push('\n');
    for id in ids {
        out.push_str(id);
        out.push('\n');
    }
    out
}

/// One hex id per line; `#` lines and blanks skipped. None when any other line is not a 64-character lowercase hex id.
pub fn parse_list(text: &str) -> Option<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !hex_id(line) {
            return None;
        }
        out.insert(line.to_string());
    }
    Some(out)
}

pub(crate) fn hex_id(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// What one sync changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// Wanted and not listed.
    pub add: BTreeSet<String>,
    /// Listed, added by this helper, and no longer wanted.
    pub remove: BTreeSet<String>,
}

impl Plan {
    pub fn is_empty(&self) -> bool {
        self.add.is_empty() && self.remove.is_empty()
    }
}

/// The plan from what the relay lists, what this helper wants listed and what its ledger says it added. A listed key
/// outside the ledger is never removed.
pub fn plan(
    listed: &BTreeSet<String>,
    wanted: &BTreeSet<String>,
    added: &BTreeSet<String>,
) -> Plan {
    Plan {
        add: wanted.difference(listed).cloned().collect(),
        remove: listed
            .intersection(added)
            .filter(|id| !wanted.contains(*id))
            .cloned()
            .collect(),
    }
}

/// The keys this helper wants listed: its own id and every paired row's key.
pub fn wanted(store: &Store, gateway_hex: &str) -> Result<BTreeSet<String>, SyncError> {
    wanted_with(store, gateway_hex, &[], AttestMode::Off)
}

/// The keys this helper wants listed under `mode`, including optional pre-paired `also` keys (e.g. relay door).
pub fn wanted_with(
    store: &Store,
    gateway_hex: &str,
    also: &[String],
    mode: AttestMode,
) -> Result<BTreeSet<String>, SyncError> {
    // The mode alone asks no pins: a policy that takes any key, as before.
    wanted_under(
        store,
        gateway_hex,
        also,
        &AttestPolicy {
            mode,
            any_key: true,
            ..AttestPolicy::default()
        },
    )
}

/// [`wanted_with`] holding each sensitive row to `policy`'s pins, as the admit does: a row attested
/// by a key the pins do not name (or by any key while nothing is pinned, unless the policy takes any key) is not wanted.
pub fn wanted_under(
    store: &Store,
    gateway_hex: &str,
    also: &[String],
    policy: &AttestPolicy,
) -> Result<BTreeSet<String>, SyncError> {
    let gw = gateway_hex.trim().to_ascii_lowercase();
    if !hex_id(&gw) {
        return Err(SyncError::Sink(
            "gateway_hex is not one 64-character hex EndpointId".to_string(),
        ));
    }
    let mut out = BTreeSet::from([gw]);
    for (idx, one) in also.iter().enumerate() {
        let id = one.trim().to_ascii_lowercase();
        if !hex_id(&id) {
            return Err(SyncError::Sink(format!(
                "also[{idx}] is not one 64-character hex EndpointId"
            )));
        }
        out.insert(id);
    }
    for row in store.paired()? {
        let id = row.endpoint_id.to_ascii_lowercase();
        // A passkey row has no carrier key, so the relay is never asked to carry it.
        if row.passkey.is_none() && row.admissible_under(policy) && hex_id(&id) {
            out.insert(id);
        }
    }
    Ok(out)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ledger {
    version: u32,
    added: BTreeSet<String>,
}

fn read_ledger(store: &Store) -> Result<BTreeSet<String>, SyncError> {
    let Some(text) = read_private(&store.dir().join(LEDGER_FILE))? else {
        return Ok(BTreeSet::new());
    };
    let ledger: Ledger =
        serde_json::from_str(&text).map_err(|_| StoreError::Corrupt(LEDGER_FILE))?;
    if ledger.version != 1 || !ledger.added.iter().all(|id| hex_id(id)) {
        return Err(StoreError::Corrupt(LEDGER_FILE).into());
    }
    Ok(ledger.added)
}

/// What a sync did: how many keys it added and removed (counts only).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    pub added: usize,
    pub removed: usize,
}

/// One sync: read the sink, plan, write the sink only when the plan changes something, then the ledger. The ledger
/// is written after the sink, so a failed write never records a key as added; a key added by hand before this helper
/// wanted it is never recorded, so it is never removed.
pub fn sync(store: &Store, gateway_hex: &str, sink: &dyn Sink) -> Result<Outcome, SyncError> {
    sync_with(store, gateway_hex, &[], AttestMode::Off, sink, None)
}

/// [`sync`] honoring `also` keys, [`AttestMode`], and an optional post-change hook.
pub fn sync_with(
    store: &Store,
    gateway_hex: &str,
    also: &[String],
    mode: AttestMode,
    sink: &dyn Sink,
    on_sync: Option<&SyncHook>,
) -> Result<Outcome, SyncError> {
    let _lock = store.lock().map_err(StoreError::from)?;
    let listed = sink.read()?;
    let wanted = wanted_with(store, gateway_hex, also, mode)?;
    let added = read_ledger(store)?;
    let plan = plan(&listed, &wanted, &added);
    if plan.is_empty() {
        return Ok(Outcome::default());
    }
    let next: BTreeSet<String> = listed
        .union(&plan.add)
        .filter(|id| !plan.remove.contains(*id))
        .cloned()
        .collect();
    sink.write(&next)?;
    let ledger = Ledger {
        version: 1,
        added: added
            .union(&plan.add)
            .filter(|id| !plan.remove.contains(*id))
            .cloned()
            .collect(),
    };
    store.write_json(LEDGER_FILE, &ledger)?;
    let outcome = Outcome {
        added: plan.add.len(),
        removed: plan.remove.len(),
    };
    if let Some(hook) = on_sync {
        hook(outcome);
    }
    Ok(outcome)
}

#[cfg(test)]
#[path = "allowlist_tests.rs"]
mod tests;
