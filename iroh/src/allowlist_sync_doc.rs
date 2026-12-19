//! Paired-list parsing (v1/v2/v3 + loose hand-written shapes), allow-list rendering, and safe 0600 file I/O.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use iroh::SecretKey;
use serde_json::{Map, Value};

use crate::allowlist::{hex_id, SyncError};
use crate::attest::{AttestMode, AttestPolicy};
use crate::pairing::{hex, valid_label};

const RENDER_HEADER: &str =
    "# The fleet iroh relay's allow-list (vulpine-reach); one paired EndpointId per line.";
pub(crate) const KNOWN_ROLES: &[&str] = &["client", "brain", "agent-signer", "gateway"];
const SENSITIVE_ROLES: &[&str] = &["brain", "agent-signer"];
const SENSITIVE_GRANT_KEYS: &[&str] = &[
    "tcp",
    "delegate_tcp",
    "hop",
    "forward",
    "door_relay",
    "doors",
];
const SENSITIVE_GRANT_WORDS: &[&str] = &[
    "tcp",
    "vulpine/tcp/1",
    "hop",
    "vulpine/hop/1",
    "door",
    "vulpine/door/1",
    "door_relay",
];

pub(crate) fn sync_err(msg: impl Into<String>) -> SyncError {
    SyncError::Sink(msg.into())
}

pub fn check_endpoint_id(value: &str, where_label: &str) -> Result<String, SyncError> {
    let normalized = value.trim().to_ascii_lowercase();
    if !hex_id(&normalized) {
        return Err(sync_err(format!(
            "{where_label} is not one 64-character hex EndpointId"
        )));
    }
    Ok(normalized)
}

pub fn is_valid_access_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (host, port_str) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((v6, after_close)) = after_open.split_once("]:") else {
            return false;
        };
        let Ok(ip) = v6.parse::<std::net::Ipv6Addr>() else {
            return false;
        };
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        (v6, after_close)
    } else {
        let Some((v4, port)) = rest.rsplit_once(':') else {
            return false;
        };
        let Ok(ip) = v4.parse::<Ipv4Addr>() else {
            return false;
        };
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
            return false;
        }
        (v4, port)
    };
    !host.is_empty() && !port_str.is_empty() && port_str.parse::<u16>().is_ok_and(|p| p != 0)
}

fn grants_need_attestation(grants: &Value) -> bool {
    match grants {
        Value::Object(map) => SENSITIVE_GRANT_KEYS.iter().any(|key| {
            map.get(*key).is_some_and(|v| match v {
                Value::Null | Value::Bool(false) => false,
                Value::Array(arr) => !arr.is_empty(),
                Value::Object(obj) => !obj.is_empty(),
                Value::String(s) => !s.is_empty(),
                Value::Number(n) => n.as_u64() != Some(0),
                Value::Bool(true) => true,
            })
        }),
        Value::Array(items) => items.iter().any(|item| {
            let word = match item {
                Value::String(s) => s.trim().to_ascii_lowercase(),
                other => other.to_string().trim().to_ascii_lowercase(),
            };
            SENSITIVE_GRANT_WORDS.contains(&word.as_str())
                || word.starts_with("tcp:")
                || word.starts_with("delegate:tcp")
                || word.starts_with("door:")
        }),
        _ => false,
    }
}

pub(crate) fn default_grants_for_role(role: &str) -> Value {
    match role {
        "brain" | "agent-signer" => {
            serde_json::json!({ "ws": false, "relay": false, "quic": [], "tcp": [] })
        }
        _ => serde_json::json!({ "ws": true, "relay": true, "quic": [], "tcp": [] }),
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PairedEntry {
    pub label: Option<String>,
    pub endpoint_id: String,
    pub role: String,
    pub grants: Option<Value>,
    pub revoked: bool,
    pub has_attestation: bool,
    /// The public key that attested the row, when the document carries one (hex in, bytes here).
    pub attester: Option<Vec<u8>>,
    pub has_passkey: bool,
    pub pre_custody: bool,
    pub paired_at: u64,
    pub last_seen: u64,
    pub known_schema: bool,
    pub(crate) raw: Map<String, Value>,
}

impl fmt::Debug for PairedEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairedEntry")
            .field("label", &self.label)
            .field("role", &self.role)
            .field("revoked", &self.revoked)
            .field("has_attestation", &self.has_attestation)
            .field("has_passkey", &self.has_passkey)
            .field("known_schema", &self.known_schema)
            .finish()
    }
}

impl PairedEntry {
    pub fn admissible(&self, mode: AttestMode) -> bool {
        if !self.known_schema || self.revoked || self.has_passkey {
            return false;
        }
        if self.has_attestation {
            return true;
        }
        match mode {
            AttestMode::Off => true,
            AttestMode::Sensitive => {
                !SENSITIVE_ROLES.contains(&self.role.as_str())
                    && !self.grants.as_ref().is_some_and(grants_need_attestation)
            }
        }
    }
}

impl PairedEntry {
    /// [`PairedEntry::admissible`] under the policy's mode, and, under `sensitive`, a row that
    /// needs an attestation is held to today's pins: its attesting key must be one of them (with nothing pinned, any
    /// key only when the policy takes any key). A row whose document carries no readable attesting key is not pinned.
    pub fn admissible_under(&self, policy: &AttestPolicy) -> bool {
        if !self.admissible(policy.mode) {
            return false;
        }
        let needs = SENSITIVE_ROLES.contains(&self.role.as_str())
            || self.grants.as_ref().is_some_and(grants_need_attestation);
        if policy.mode != AttestMode::Sensitive || !self.has_attestation || !needs {
            return true;
        }
        match &self.attester {
            Some(key) => policy.pins_key(key),
            None => policy.keys.is_empty() && policy.any_key,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairedDocument {
    pub version: Option<u32>,
    pub container_key: Option<String>,
    pub entries: Vec<PairedEntry>,
}

fn parse_entry(row: &Value, index: usize, version: Option<u32>) -> Result<PairedEntry, SyncError> {
    let Some(obj) = row.as_object() else {
        return Err(sync_err(format!("paired row {index} is not an object")));
    };
    let revoked = match obj.get("revoked") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(sync_err(format!(
                "paired row {index} has an invalid revoked flag"
            )))
        }
    };
    let raw_id = obj.get("endpoint_id").or_else(|| obj.get("endpointId"));
    let endpoint_id = match raw_id {
        None => {
            if !revoked {
                return Err(sync_err(format!("paired row {index} has no endpoint_id")));
            }
            String::new()
        }
        Some(v) if revoked && !v.is_string() => String::new(),
        Some(v) => {
            let text = v.as_str().ok_or_else(|| {
                sync_err(format!(
                    "paired row {index}'s endpoint_id is not one 64-character hex EndpointId"
                ))
            })?;
            check_endpoint_id(text, &format!("paired row {index}'s endpoint_id"))?
        }
    };

    let label = match obj.get("label") {
        Some(Value::String(s)) => {
            if !valid_label(s) {
                return Err(sync_err(format!("paired row {index} has an invalid label")));
            }
            Some(s.clone())
        }
        Some(Value::Null) | None => {
            if version.is_some_and(|v| v >= 2) {
                return Err(sync_err(format!("paired row {index} is missing a label")));
            }
            None
        }
        Some(_) => return Err(sync_err(format!("paired row {index} has an invalid label"))),
    };

    let mut known_schema = true;
    let role = match obj.get("role") {
        None => "client".to_string(),
        Some(Value::String(s)) => {
            if !KNOWN_ROLES.contains(&s.as_str()) {
                if version == Some(3) {
                    known_schema = false;
                } else {
                    return Err(sync_err(format!(
                        "paired row {index} has an unsupported role"
                    )));
                }
            }
            s.clone()
        }
        Some(_) => {
            if version == Some(3) {
                known_schema = false;
                "unknown".to_string()
            } else {
                return Err(sync_err(format!("paired row {index} has an invalid role")));
            }
        }
    };

    let paired_at = parse_u64_field(obj, "paired_at", index)?;
    let last_seen = parse_u64_field(obj, "last_seen", index)?;
    let pre_custody = obj
        .get("pre_custody")
        .and_then(Value::as_bool)
        .unwrap_or(matches!(version, Some(1 | 2)));

    Ok(PairedEntry {
        label,
        endpoint_id,
        role,
        grants: obj.get("grants").cloned(),
        revoked,
        has_attestation: obj.get("attestation").is_some_and(|v| !v.is_null()),
        attester: obj
            .get("attestation")
            .and_then(|a| a.get("public_key"))
            .and_then(Value::as_str)
            .and_then(|key| reach_core::hex::unhex(key.trim())),
        has_passkey: obj.get("passkey").is_some_and(|v| !v.is_null()),
        pre_custody,
        paired_at,
        last_seen,
        known_schema,
        raw: obj.clone(),
    })
}

fn parse_u64_field(obj: &Map<String, Value>, field: &str, index: usize) -> Result<u64, SyncError> {
    match obj.get(field) {
        None => Ok(0),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| sync_err(format!("paired row {index} has an invalid {field}"))),
        Some(_) => Err(sync_err(format!(
            "paired row {index} has an invalid {field}"
        ))),
    }
}

pub fn parse_paired_document(data: &Value) -> Result<PairedDocument, SyncError> {
    if let Some(arr) = data.as_array() {
        let entries = arr
            .iter()
            .enumerate()
            .map(|(idx, row)| parse_entry(row, idx + 1, None))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(PairedDocument {
            version: None,
            container_key: None,
            entries,
        });
    }
    let Some(obj) = data.as_object() else {
        return Err(sync_err(
            "the paired list is neither a list nor an object holding one",
        ));
    };
    let version = match obj.get("version") {
        None => None,
        Some(Value::Number(n)) => {
            let v = n
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| sync_err("the paired list has a non-integer version"))?;
            if !matches!(v, 1..=3) {
                return Err(sync_err(format!("unsupported paired list version {v}")));
            }
            Some(v)
        }
        Some(_) => return Err(sync_err("the paired list has a non-integer version")),
    };
    let container_key = ["rows", "devices", "paired"]
        .into_iter()
        .find(|key| obj.get(*key).is_some_and(Value::is_array))
        .ok_or_else(|| {
            sync_err("the paired list is an object with no `rows`, `devices` or `paired` list")
        })?;
    if version.is_some()
        && obj
            .keys()
            .any(|k| k != "version" && k.as_str() != container_key)
    {
        return Err(sync_err("the paired list carries unknown top-level fields"));
    }
    let rows = obj[container_key].as_array().expect("checked array");
    let entries = rows
        .iter()
        .enumerate()
        .map(|(idx, row)| parse_entry(row, idx + 1, version))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(PairedDocument {
        version,
        container_key: Some(container_key.to_string()),
        entries,
    })
}

pub(crate) fn check_safe_file_path(path: &Path) -> Result<(), SyncError> {
    if path.as_os_str().is_empty() || path.file_name().is_none() {
        return Err(sync_err("refusing empty or directory state path"));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(sync_err("refusing path traversal in state file path"));
    }
    Ok(())
}

pub(crate) fn read_text_safe(path: &Path, check_permissions: bool) -> Result<String, SyncError> {
    use std::io::Read as _;
    use std::os::unix::fs::MetadataExt as _;
    const MAX_SYNC_STATE_BYTES: u64 = 4 * 1024 * 1024;
    check_safe_file_path(path)?;
    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| sync_err(format!("cannot stat state file: {}", e.kind())))?;
    if lmeta.file_type().is_symlink() {
        return Err(sync_err("refusing symlinked state file"));
    }
    if !lmeta.file_type().is_file() {
        return Err(sync_err("state path is not a regular file"));
    }
    let file = fs::File::open(path)
        .map_err(|e| sync_err(format!("cannot read state file: {}", e.kind())))?;
    let meta = file
        .metadata()
        .map_err(|e| sync_err(format!("cannot stat state file: {}", e.kind())))?;
    if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Err(sync_err("refusing symlinked state file"));
    }
    if check_permissions && (meta.permissions().mode() & 0o077) != 0 {
        return Err(sync_err("state file permissions must be owner-only (0600)"));
    }
    if meta.len() > MAX_SYNC_STATE_BYTES {
        return Err(sync_err("state file exceeds maximum size"));
    }
    let mut text = String::new();
    file.take(MAX_SYNC_STATE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| sync_err(format!("cannot read state file: {}", e.kind())))?;
    if text.len() as u64 > MAX_SYNC_STATE_BYTES {
        return Err(sync_err("state file exceeds maximum size"));
    }
    Ok(text)
}

pub(crate) fn write_atomic_private(path: &Path, text: &str) -> Result<(), SyncError> {
    check_safe_file_path(path)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(sync_err("refusing to overwrite symlinked file"));
        }
        if !meta.file_type().is_file() {
            return Err(sync_err("refusing to overwrite non-regular file"));
        }
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| sync_err(e.to_string()))?;
    }
    let rand = hex(&SecretKey::generate().to_bytes()[..4]);
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = path.with_file_name(format!(".{name}.tmp.{}.{rand}", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(sync_err(e.to_string()));
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(sync_err(e.to_string()));
    }
    Ok(())
}

pub fn load_paired_file(path: &Path, check_permissions: bool) -> Result<PairedDocument, SyncError> {
    let raw = read_text_safe(path, check_permissions)?;
    let data: Value = serde_json::from_str(&raw)
        .map_err(|_| sync_err("cannot read the paired list: invalid JSON"))?;
    parse_paired_document(&data)
}

pub fn read_endpoint_id_file(path: &Path, label: &str) -> Result<String, SyncError> {
    let raw = read_text_safe(path, false)?;
    check_endpoint_id(raw.trim(), label)
}

pub fn wanted_ids(
    doc: &PairedDocument,
    gateway_id: Option<&str>,
    also: &[String],
    attest_mode: AttestMode,
) -> Result<Vec<String>, SyncError> {
    // The mode alone asks no pins: a policy that takes any key, as before.
    wanted_ids_under(
        doc,
        gateway_id,
        also,
        &AttestPolicy {
            mode: attest_mode,
            any_key: true,
            ..AttestPolicy::default()
        },
    )
}

/// [`wanted_ids`] holding each sensitive row to `policy`'s pins ([`PairedEntry::admissible_under`]).
pub fn wanted_ids_under(
    doc: &PairedDocument,
    gateway_id: Option<&str>,
    also: &[String],
    policy: &AttestPolicy,
) -> Result<Vec<String>, SyncError> {
    let mut ids = Vec::new();
    let mut seen = BTreeSet::new();
    let mut push = |id: String| {
        if seen.insert(id.clone()) {
            ids.push(id);
        }
    };
    if let Some(gw) = gateway_id {
        push(check_endpoint_id(gw, "the gateway id")?);
    }
    for (idx, one) in also.iter().enumerate() {
        push(check_endpoint_id(
            one,
            &format!("--also-id-file {}", idx + 1),
        )?);
    }
    for entry in &doc.entries {
        if entry.admissible_under(policy) && !entry.endpoint_id.is_empty() {
            push(entry.endpoint_id.clone());
        }
    }
    Ok(ids)
}

pub fn render_allowlist(ids: &[String]) -> Result<String, SyncError> {
    let mut out = String::from(RENDER_HEADER);
    out.push('\n');
    let mut seen = BTreeSet::new();
    for one in ids {
        let id = check_endpoint_id(one, "rendered endpoint_id")?;
        if seen.insert(id.clone()) {
            out.push_str(&id);
            out.push('\n');
        }
    }
    Ok(out)
}

pub fn parse_allowlist(text: &str) -> Result<Vec<String>, SyncError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !hex_id(line) {
            return Err(sync_err(
                "rendered allow-list contains an invalid EndpointId line",
            ));
        }
        let id = line.to_string();
        if seen.insert(id.clone()) {
            out.push(id);
        }
    }
    Ok(out)
}
