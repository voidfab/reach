//! Pairing-to-allowlist sync hook, live HTTP access responder, and restart-safe direct UDP port +
//! discovery address refresh contract.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::allowlist::{hex_id, SyncError, LEDGER_FILE, LIST_FILE};
use crate::attest::{AttestMode, AttestPolicy};
use crate::pairing::{now_secs, valid_label, ENDPOINT_ID_FILE, PAIRED_VERSION};
use crate::relay_access::{MAX_HEAD, READ_WAIT};

#[path = "allowlist_sync_direct.rs"]
mod direct_sync;
#[path = "allowlist_sync_doc.rs"]
mod doc;

pub use crate::relay_access::{
    parse_asked_key, AccessCounts, RelayAccessResponder, RelayAccessServer,
};
pub use direct_sync::{
    DialPath, DialResult, DirectUdpHelper, DiscoveryRecord, HelperNetworkConfig, PhoneClient,
    PhoneGatewayRecord, RelayDiscoveryRegistry,
};
pub use doc::{
    check_endpoint_id, is_valid_access_url, load_paired_file, parse_allowlist,
    parse_paired_document, read_endpoint_id_file, render_allowlist, wanted_ids, wanted_ids_under,
    PairedDocument, PairedEntry,
};

use doc::{
    check_safe_file_path, default_grants_for_role, read_text_safe, sync_err, write_atomic_private,
    KNOWN_ROLES,
};

pub const MAX_HTTP_HEAD: usize = MAX_HEAD;
pub const HTTP_READ_WAIT: Duration = READ_WAIT;
pub const LEDGER_VERSION: u32 = 1;
pub const PAIRED_FILE: &str = "paired.json";
pub const GATEWAY_FILE: &str = "gateway.json";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncOutcome {
    pub added: usize,
    pub removed: usize,
    pub total: usize,
    pub changed: bool,
}

#[derive(Debug, Clone)]
pub struct PairRequest {
    pub label: String,
    pub endpoint_id: String,
    pub role: String,
    pub grants: Option<Value>,
    pub attestation: Option<Value>,
    pub passkey: Option<Value>,
    pub now: Option<u64>,
}

impl PairRequest {
    pub fn client(label: impl Into<String>, endpoint_id: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            endpoint_id: endpoint_id.into(),
            role: "client".to_string(),
            grants: None,
            attestation: None,
            passkey: None,
            now: None,
        }
    }
}

pub struct RelayAllowlistSyncConfig {
    pub paired_path: PathBuf,
    pub allowlist_path: PathBuf,
    pub ledger_path: Option<PathBuf>,
    pub gateway_id: Option<String>,
    pub gateway_id_file: Option<PathBuf>,
    pub also_ids: Vec<String>,
    pub also_id_files: Vec<PathBuf>,
    pub attest_mode: AttestMode,
    /// When set, sensitive rows are also held to this policy's pinned attester keys (and it replaces
    /// `attest_mode`). `None`: the mode alone, as before.
    pub attest_policy: Option<AttestPolicy>,
    pub preserve_hand_listed: bool,
    pub check_paired_permissions: bool,
    pub on_sync: Option<Arc<dyn Fn(SyncOutcome) + Send + Sync>>,
}

impl RelayAllowlistSyncConfig {
    pub fn new(paired_path: PathBuf, allowlist_path: PathBuf) -> Self {
        Self {
            paired_path,
            allowlist_path,
            ledger_path: None,
            gateway_id: None,
            gateway_id_file: None,
            also_ids: Vec::new(),
            also_id_files: Vec::new(),
            attest_mode: AttestMode::Off,
            attest_policy: None,
            preserve_hand_listed: true,
            check_paired_permissions: false,
            on_sync: None,
        }
    }
}

#[derive(Default)]
struct SyncState {
    last_digest: Option<String>,
    history: Vec<SyncOutcome>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SyncLedger {
    version: u32,
    added: Vec<String>,
}

pub struct RelayAllowlistSync {
    paired_path: PathBuf,
    allowlist_path: PathBuf,
    ledger_path: PathBuf,
    gateway_id: Option<String>,
    gateway_id_file: Option<PathBuf>,
    also_ids: Vec<String>,
    also_id_files: Vec<PathBuf>,
    attest_mode: AttestMode,
    attest_policy: Option<AttestPolicy>,
    preserve_hand_listed: bool,
    check_paired_permissions: bool,
    on_sync: Option<Arc<dyn Fn(SyncOutcome) + Send + Sync>>,
    state: Mutex<SyncState>,
}

impl RelayAllowlistSync {
    pub fn new(cfg: RelayAllowlistSyncConfig) -> Result<Self, SyncError> {
        check_safe_file_path(&cfg.paired_path)?;
        check_safe_file_path(&cfg.allowlist_path)?;
        if let Some(path) = &cfg.ledger_path {
            check_safe_file_path(path)?;
        }
        if let Some(path) = &cfg.gateway_id_file {
            check_safe_file_path(path)?;
        }
        for path in &cfg.also_id_files {
            check_safe_file_path(path)?;
        }
        let gateway_id = cfg
            .gateway_id
            .as_deref()
            .map(|id| check_endpoint_id(id, "gateway_id"))
            .transpose()?;
        let also_ids = cfg
            .also_ids
            .iter()
            .enumerate()
            .map(|(i, id)| check_endpoint_id(id, &format!("also_ids[{}]", i + 1)))
            .collect::<Result<Vec<_>, _>>()?;
        let ledger_path = cfg
            .ledger_path
            .unwrap_or_else(|| cfg.allowlist_path.with_file_name(LEDGER_FILE));
        Ok(Self {
            paired_path: cfg.paired_path,
            allowlist_path: cfg.allowlist_path,
            ledger_path,
            gateway_id,
            gateway_id_file: cfg.gateway_id_file,
            also_ids,
            also_id_files: cfg.also_id_files,
            attest_mode: cfg.attest_mode,
            attest_policy: cfg.attest_policy,
            preserve_hand_listed: cfg.preserve_hand_listed,
            check_paired_permissions: cfg.check_paired_permissions,
            on_sync: cfg.on_sync,
            state: Mutex::new(SyncState::default()),
        })
    }

    pub fn in_dir(dir: &Path, gateway_id: Option<String>) -> Result<Self, SyncError> {
        let mut cfg = RelayAllowlistSyncConfig::new(dir.join(PAIRED_FILE), dir.join(LIST_FILE));
        cfg.gateway_id = gateway_id;
        let id_file = dir.join(ENDPOINT_ID_FILE);
        if cfg.gateway_id.is_none() && id_file.exists() {
            cfg.gateway_id_file = Some(id_file);
        }
        Self::new(cfg)
    }

    fn resolve_gateway_and_also(&self) -> Result<(Option<String>, Vec<String>), SyncError> {
        let gateway = match &self.gateway_id_file {
            Some(path) => Some(read_endpoint_id_file(path, "the gateway id file")?),
            None => self.gateway_id.clone(),
        };
        let mut also = self.also_ids.clone();
        for (idx, path) in self.also_id_files.iter().enumerate() {
            also.push(read_endpoint_id_file(
                path,
                &format!("--also-id-file {}", idx + 1),
            )?);
        }
        Ok((gateway, also))
    }

    fn load_doc_or_empty(&self) -> Result<PairedDocument, SyncError> {
        if !self.paired_path.exists() {
            return Ok(PairedDocument {
                version: Some(PAIRED_VERSION),
                container_key: Some("rows".to_string()),
                entries: Vec::new(),
            });
        }
        load_paired_file(&self.paired_path, self.check_paired_permissions)
    }

    fn write_doc(&self, entries: &[PairedEntry]) -> Result<(), SyncError> {
        let mut rows = Vec::with_capacity(entries.len());
        for entry in entries {
            if !entry.known_schema && !entry.raw.is_empty() {
                rows.push(Value::Object(entry.raw.clone()));
                continue;
            }
            let mut row = Map::new();
            row.insert(
                "label".to_string(),
                entry
                    .label
                    .as_ref()
                    .map_or(Value::Null, |l| Value::String(l.clone())),
            );
            row.insert(
                "endpoint_id".to_string(),
                Value::String(entry.endpoint_id.clone()),
            );
            row.insert("role".to_string(), Value::String(entry.role.clone()));
            row.insert(
                "grants".to_string(),
                entry
                    .grants
                    .clone()
                    .unwrap_or_else(|| default_grants_for_role(&entry.role)),
            );
            row.insert("paired_at".to_string(), Value::from(entry.paired_at));
            row.insert("last_seen".to_string(), Value::from(entry.last_seen));
            if entry.revoked {
                row.insert("revoked".to_string(), Value::Bool(true));
            }
            if entry.pre_custody {
                row.insert("pre_custody".to_string(), Value::Bool(true));
            }
            if let Some(att) = entry.raw.get("attestation").filter(|v| !v.is_null()) {
                row.insert("attestation".to_string(), att.clone());
            }
            if let Some(pk) = entry.raw.get("passkey").filter(|v| !v.is_null()) {
                row.insert("passkey".to_string(), pk.clone());
            }
            rows.push(Value::Object(row));
        }
        let payload = serde_json::json!({ "version": PAIRED_VERSION, "rows": rows });
        let text = serde_json::to_string_pretty(&payload)
            .map_err(|_| sync_err("failed to serialize paired.json"))?;
        write_atomic_private(&self.paired_path, &format!("{text}\n"))
    }

    fn read_allowlist_file(&self) -> Result<Vec<String>, SyncError> {
        if !self.allowlist_path.exists() {
            return Ok(Vec::new());
        }
        parse_allowlist(&read_text_safe(&self.allowlist_path, false)?)
    }

    fn read_ledger(&self) -> Result<BTreeSet<String>, SyncError> {
        if !self.ledger_path.exists() {
            return Ok(BTreeSet::new());
        }
        let raw = read_text_safe(&self.ledger_path, false)?;
        let ledger: SyncLedger = serde_json::from_str(&raw)
            .map_err(|_| sync_err("relay allow-list ledger is corrupt"))?;
        if ledger.version != LEDGER_VERSION {
            return Err(sync_err(
                "relay allow-list ledger has an unsupported version",
            ));
        }
        ledger
            .added
            .iter()
            .map(|id| check_endpoint_id(id, "ledger entry"))
            .collect()
    }

    fn write_ledger(&self, added: &BTreeSet<String>) -> Result<(), SyncError> {
        let ledger = SyncLedger {
            version: LEDGER_VERSION,
            added: added.iter().cloned().collect(),
        };
        let text = serde_json::to_string_pretty(&ledger)
            .map_err(|_| sync_err("failed to serialize relay allow-list ledger"))?;
        write_atomic_private(&self.ledger_path, &format!("{text}\n"))
    }

    fn paired_digest(&self) -> Result<String, SyncError> {
        let mut hasher = blake3::Hasher::new();
        if self.paired_path.exists() {
            hasher.update(
                read_text_safe(&self.paired_path, self.check_paired_permissions)?.as_bytes(),
            );
        }
        if let Some(path) = &self.gateway_id_file {
            if path.exists() {
                hasher.update(read_text_safe(path, false)?.as_bytes());
            }
        }
        for path in &self.also_id_files {
            if path.exists() {
                hasher.update(read_text_safe(path, false)?.as_bytes());
            }
        }
        Ok(hasher.finalize().to_hex().to_string())
    }

    fn wanted_locked(&self) -> Result<Vec<String>, SyncError> {
        let (gateway, also) = self.resolve_gateway_and_also()?;
        let doc = self.load_doc_or_empty()?;
        match &self.attest_policy {
            Some(policy) => wanted_ids_under(&doc, gateway.as_deref(), &also, policy),
            None => wanted_ids(&doc, gateway.as_deref(), &also, self.attest_mode),
        }
    }

    pub fn wanted(&self) -> Result<Vec<String>, SyncError> {
        let _guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        self.wanted_locked()
    }

    pub fn rendered(&self) -> Result<String, SyncError> {
        render_allowlist(&self.wanted()?)
    }

    pub fn allows(&self, endpoint_id: &str) -> bool {
        let Ok(normalized) = check_endpoint_id(endpoint_id, "endpoint_id") else {
            return false;
        };
        self.wanted()
            .map(|ids| ids.iter().any(|id| id == &normalized))
            .unwrap_or(false)
    }

    fn sync_locked(&self, state: &mut SyncState) -> Result<SyncOutcome, SyncError> {
        let listed = self.read_allowlist_file()?;
        let wanted = self.wanted_locked()?;
        let ledger_added: BTreeSet<String> = if self.preserve_hand_listed {
            self.read_ledger()?
        } else {
            listed.iter().cloned().collect()
        };
        let listed_set: BTreeSet<String> = listed.iter().cloned().collect();
        let wanted_set: BTreeSet<String> = wanted.iter().cloned().collect();

        let added: Vec<String> = wanted
            .iter()
            .filter(|k| !listed_set.contains(*k))
            .cloned()
            .collect();
        let removed: Vec<String> = if self.preserve_hand_listed {
            listed
                .iter()
                .filter(|k| ledger_added.contains(*k) && !wanted_set.contains(*k))
                .cloned()
                .collect()
        } else {
            listed
                .iter()
                .filter(|k| !wanted_set.contains(*k))
                .cloned()
                .collect()
        };
        let removed_set: BTreeSet<String> = removed.iter().cloned().collect();

        if added.is_empty() && removed.is_empty() && self.allowlist_path.exists() {
            state.last_digest = Some(self.paired_digest()?);
            return Ok(SyncOutcome {
                added: 0,
                removed: 0,
                total: listed.len(),
                changed: false,
            });
        }

        let mut next_list = Vec::new();
        let mut seen = BTreeSet::new();
        for key in wanted.iter().chain(
            listed
                .iter()
                .filter(|k| !wanted_set.contains(*k) && !removed_set.contains(*k)),
        ) {
            if seen.insert(key.clone()) {
                next_list.push(key.clone());
            }
        }
        let rendered = render_allowlist(&next_list)?;
        write_atomic_private(&self.allowlist_path, &rendered)?;

        if self.preserve_hand_listed {
            let mut next_ledger = ledger_added;
            for key in &added {
                next_ledger.insert(key.clone());
            }
            for key in &removed_set {
                next_ledger.remove(key);
            }
            self.write_ledger(&next_ledger)?;
        }

        state.last_digest = Some(self.paired_digest()?);
        let outcome = SyncOutcome {
            added: added.len(),
            removed: removed.len(),
            total: next_list.len(),
            changed: true,
        };
        state.history.push(outcome);
        Ok(outcome)
    }

    fn notify(&self, outcome: SyncOutcome) {
        if outcome.changed {
            if let Some(cb) = &self.on_sync {
                cb(outcome);
            }
        }
    }

    pub fn sync(&self) -> Result<SyncOutcome, SyncError> {
        let outcome = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            self.sync_locked(&mut state)?
        };
        self.notify(outcome);
        Ok(outcome)
    }

    pub fn sync_if_changed(&self) -> Result<SyncOutcome, SyncError> {
        let outcome = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let digest = self.paired_digest()?;
            if state.last_digest.as_deref() != Some(digest.as_str())
                || !self.allowlist_path.exists()
            {
                self.sync_locked(&mut state)?
            } else {
                SyncOutcome {
                    added: 0,
                    removed: 0,
                    total: self.read_allowlist_file()?.len(),
                    changed: false,
                }
            }
        };
        self.notify(outcome);
        Ok(outcome)
    }

    pub fn pair(&self, req: PairRequest) -> Result<SyncOutcome, SyncError> {
        if !valid_label(&req.label) {
            return Err(sync_err("invalid device label"));
        }
        if !KNOWN_ROLES.contains(&req.role.as_str()) {
            return Err(sync_err("unsupported pairing role"));
        }
        let normalized_id = check_endpoint_id(&req.endpoint_id, "paired endpoint_id")?;
        let stamp = req.now.unwrap_or_else(now_secs);

        let outcome = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let doc = self.load_doc_or_empty()?;
            let mut kept = Vec::with_capacity(doc.entries.len() + 1);
            for entry in doc.entries {
                if entry.revoked
                    && (entry.label.as_deref() == Some(req.label.as_str())
                        || entry.endpoint_id == normalized_id)
                {
                    continue;
                }
                if entry.label.as_deref() == Some(req.label.as_str()) {
                    return Err(sync_err("that label is already paired; revoke it first"));
                }
                if entry.endpoint_id == normalized_id {
                    return Err(sync_err("that key is already paired"));
                }
                kept.push(entry);
            }
            let mut raw = Map::new();
            let has_attestation = req.attestation.is_some();
            let attester = req
                .attestation
                .as_ref()
                .and_then(|att| att.get("public_key"))
                .and_then(Value::as_str)
                .and_then(|key| reach_core::hex::unhex(key.trim()));
            if let Some(att) = req.attestation {
                raw.insert("attestation".to_string(), att);
            }
            let has_passkey = req.passkey.is_some();
            if let Some(pk) = req.passkey {
                raw.insert("passkey".to_string(), pk);
            }
            kept.push(PairedEntry {
                label: Some(req.label),
                endpoint_id: normalized_id,
                grants: Some(
                    req.grants
                        .unwrap_or_else(|| default_grants_for_role(&req.role)),
                ),
                role: req.role,
                revoked: false,
                has_attestation,
                attester,
                has_passkey,
                pre_custody: false,
                paired_at: stamp,
                last_seen: stamp,
                known_schema: true,
                raw,
            });
            self.write_doc(&kept)?;
            self.sync_locked(&mut state)?
        };
        self.notify(outcome);
        Ok(outcome)
    }

    pub fn revoke(&self, label_or_id: &str, soft: bool) -> Result<SyncOutcome, SyncError> {
        let target = label_or_id.trim();
        let target_lower = target.to_ascii_lowercase();
        let target_id = hex_id(&target_lower).then_some(target_lower);

        let outcome = {
            let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let doc = self.load_doc_or_empty()?;
            let mut found = false;
            let mut next_entries = Vec::with_capacity(doc.entries.len());
            for mut entry in doc.entries {
                let matches = entry.label.as_deref() == Some(target)
                    || target_id
                        .as_deref()
                        .is_some_and(|id| entry.endpoint_id == id);
                if !matches {
                    next_entries.push(entry);
                    continue;
                }
                found = true;
                if soft {
                    entry.revoked = true;
                    entry.raw.insert("revoked".to_string(), Value::Bool(true));
                    next_entries.push(entry);
                }
            }
            if !found {
                return Err(sync_err("no matching paired row to revoke"));
            }
            self.write_doc(&next_entries)?;
            self.sync_locked(&mut state)?
        };
        self.notify(outcome);
        Ok(outcome)
    }

    pub fn history(&self) -> Vec<SyncOutcome> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .history
            .clone()
    }
}

#[cfg(test)]
#[path = "allowlist_sync_tests.rs"]
mod tests;
