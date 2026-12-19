//! `paired.json` as it is read and written: the versions this porter reads, and the rows of a
//! version 3 file it cannot read.
//!
//! **A row this porter cannot read is skipped, not the whole file refused.** A newer porter may write a row with a
//! grant word, a role or a field this one does not know. Such a row is not paired here: its key is refused as any
//! unknown key is, and every other row works. Nothing of the row is guessed at, so it can never admit more than was
//! written. The row is kept as written through this porter's own writes, its label and key still count as taken,
//! and `revoke` removes it.
//!
//! What is still the whole file, and so every key refused: a version this reader does not know, a field beside
//! `rows`, a row with no label or no key to hold, and a label or key named twice. Version 1 and 2 files are read as
//! they always were (one bad row is the whole file): only an older build writes them, so no new word reaches one.

use serde::ser::{SerializeSeq, SerializeStruct};
use serde::{Deserialize, Serialize, Serializer};

use reach_core::PeerId;

use super::{valid_label, Grants, Paired, Role, StoreError, PAIRED_FILE};

/// The version this store writes (rows carry `attestation` and `pre_custody`; a binary from before custody reads a
/// version 3 file
/// as corrupt and refuses every key, fail closed).
pub const PAIRED_VERSION: u32 = 3;
/// The roles version: rows with role and grants, no custody fields. Read as `pre_custody`.
const PAIRED_VERSION_ROLES: u32 = 2;

/// A row this porter cannot read: what it must hold of it (the label and the key, so neither is given out twice)
/// and the row as written, to write back. No `Debug`: the row holds a key.
pub(super) struct Skipped {
    pub(super) label: String,
    pub(super) endpoint_id: String,
    raw: serde_json::Value,
}

/// The paired list in memory: the rows this porter reads, and the ones it skipped.
#[derive(Default)]
pub(super) struct PairedFile {
    pub(super) rows: Vec<Paired>,
    pub(super) skipped: Vec<Skipped>,
}

impl PairedFile {
    /// Whether `label` names a row, read or skipped.
    pub(super) fn holds_label(&self, label: &str) -> bool {
        self.rows.iter().any(|p| p.label == label) || self.skipped.iter().any(|s| s.label == label)
    }

    /// Whether `label` or the key `id` names a row, read or skipped (one label per key and one key per label).
    pub(super) fn holds(&self, label: &str, id: &str) -> bool {
        self.rows
            .iter()
            .any(|p| p.label == label || p.endpoint_id == id)
            || self
                .skipped
                .iter()
                .any(|s| s.label == label || s.endpoint_id == id)
    }
}

/// Written as version 3: the rows this porter reads, then the skipped rows as they were written.
impl Serialize for PairedFile {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        struct Rows<'a>(&'a PairedFile);
        impl Serialize for Rows<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let file = self.0;
                let mut seq =
                    serializer.serialize_seq(Some(file.rows.len() + file.skipped.len()))?;
                for row in &file.rows {
                    seq.serialize_element(row)?;
                }
                for skipped in &file.skipped {
                    seq.serialize_element(&skipped.raw)?;
                }
                seq.end()
            }
        }
        let mut out = serializer.serialize_struct("PairedFile", 2)?;
        out.serialize_field("version", &PAIRED_VERSION)?;
        out.serialize_field("rows", &Rows(self))?;
        out.end()
    }
}

/// The first `paired.json` (version 1): read as `client` rows with today's grants, and written only by a downgrade.
#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PairedFileV1 {
    pub(super) version: u32,
    pub(super) paired: Vec<PairedV1>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct PairedV1 {
    pub(super) label: String,
    pub(super) endpoint_id: String,
    pub(super) paired_at: u64,
    pub(super) last_seen: u64,
}

/// The one field every version of the store's files has.
#[derive(Deserialize)]
pub(super) struct VersionProbe {
    pub(super) version: u32,
}

/// The roles row (version 2): no custody fields.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairedV2 {
    label: String,
    endpoint_id: String,
    role: Role,
    grants: Grants,
    paired_at: u64,
    last_seen: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PairedFileV2 {
    #[serde(rename = "version")]
    _version: u32,
    rows: Vec<PairedV2>,
}

/// A version 3 file with its rows not yet read, so one row this reader cannot read does not fail the rest.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairedFileV3 {
    #[serde(rename = "version")]
    _version: u32,
    rows: Vec<serde_json::Value>,
}

/// The two fields a skipped row must still have. Other fields are not looked at.
#[derive(Deserialize)]
struct Named {
    label: String,
    endpoint_id: String,
}

/// Parse `paired.json` of any version this reader knows (see the module doc); anything else is corrupt.
pub(super) fn parse_paired(text: &str) -> Result<PairedFile, StoreError> {
    const BAD: StoreError = StoreError::Corrupt(PAIRED_FILE);
    let probe: VersionProbe = serde_json::from_str(text).map_err(|_| BAD)?;
    let mut file = PairedFile::default();
    match probe.version {
        1 => {
            let old: PairedFileV1 = serde_json::from_str(text).map_err(|_| BAD)?;
            file.rows = old
                .paired
                .into_iter()
                .map(|p| Paired {
                    label: p.label,
                    endpoint_id: p.endpoint_id,
                    role: Role::Client,
                    grants: Grants::legacy_client(),
                    attestation: None,
                    passkey: None,
                    pre_custody: true,
                    paired_at: p.paired_at,
                    last_seen: p.last_seen,
                })
                .collect();
        }
        PAIRED_VERSION_ROLES => {
            let old: PairedFileV2 = serde_json::from_str(text).map_err(|_| BAD)?;
            file.rows = old
                .rows
                .into_iter()
                .map(|p| Paired {
                    label: p.label,
                    endpoint_id: p.endpoint_id,
                    role: p.role,
                    grants: p.grants,
                    attestation: None,
                    passkey: None,
                    pre_custody: true,
                    paired_at: p.paired_at,
                    last_seen: p.last_seen,
                })
                .collect();
        }
        PAIRED_VERSION => {
            let raw: PairedFileV3 = serde_json::from_str(text).map_err(|_| BAD)?;
            for row in raw.rows {
                match serde_json::from_value::<Paired>(row.clone()) {
                    Ok(read) if read.grants.check(read.role).is_ok() => file.rows.push(read),
                    _ => file.skipped.push(skipped(row).ok_or(BAD)?),
                }
            }
        }
        _ => return Err(BAD),
    }
    // An older file has no row to skip: a row whose grants leave its role is the whole file, as it always was.
    if file.rows.iter().any(|p| {
        p.grants.check(p.role).is_err()
            || !valid_label(&p.label)
            || p.endpoint_id.parse::<PeerId>().is_err()
            || p.passkey.as_ref().is_some_and(|pk| pk.rule().is_none())
    }) {
        return Err(BAD);
    }
    let names: Vec<(&str, &str)> = file
        .rows
        .iter()
        .map(|p| (p.label.as_str(), p.endpoint_id.as_str()))
        .chain(
            file.skipped
                .iter()
                .map(|s| (s.label.as_str(), s.endpoint_id.as_str())),
        )
        .collect();
    for (i, (label, id)) in names.iter().enumerate() {
        if names[..i].iter().any(|(l, k)| l == label || k == id) {
            return Err(BAD);
        }
    }
    Ok(file)
}

/// A row to skip: it must name a label that is a label and a key that is a key. Anything less is not a row.
fn skipped(raw: serde_json::Value) -> Option<Skipped> {
    let named: Named = serde_json::from_value(raw.clone()).ok()?;
    if !valid_label(&named.label) || named.endpoint_id.parse::<PeerId>().is_err() {
        return None;
    }
    Some(Skipped {
        label: named.label,
        endpoint_id: named.endpoint_id,
        raw,
    })
}
