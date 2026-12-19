//! The Admin's reach switch: the helper reads one key, `reach.enabled`,
//! from the gateway's Admin config overlay and lets it win over the config file's `[reach] enabled`.
//!
//! - **Where**: `<gateway state>/admin-config-overlay.json`, the gateway's state folder resolved the way the gateway
//!   resolves it: the first of the process's state folders ([`crate::names`]) under `$HOME/.local/state` that exists,
//!   else the first. No environment variable moves it (the gateway honors none), and a folder under `/Volumes` is
//!   refused, as the gateway refuses it.
//! - **What**: the same checks the gateway's reader makes: a
//!   regular file, not readable by others, at most 64 KiB, the overlay's JSON with `"schema": 1`. Only
//!   `fields["reach.enabled"]` is read, and only a JSON boolean.
//! - **Precedence**: the overlay's value when present; the config file's otherwise. Missing file or missing key: the
//!   config file's.
//! - **Never open from a bad file**: an overlay that fails a check, or a key that is not a boolean, leaves the config
//!   file's value and logs one line. A corrupt overlay never turns reach on.
//! - **When**: read once per command (the helper's `serve` at its start), so a change takes effect when the reach
//!   helper restarts.
//!
//! Read-only: this crate never writes the overlay (only the gateway does).

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use crate::names::{self, Names};
use crate::settings::{first_existing, HelperSettings};

/// The overlay's file name in the gateway's state folder (the gateway's `OVERLAY_FILE`).
pub const OVERLAY_FILE: &str = "admin-config-overlay.json";
/// The one key the helper reads.
pub const OVERLAY_KEY: &str = "reach.enabled";
/// The gateway's cap on the file (`FILE_MAX_BYTES`).
pub const OVERLAY_MAX_BYTES: u64 = 64 * 1024;
const SCHEMA: u64 = 1;

/// The gateway's state folder under `home` and the process's names, or None when it would sit under `/Volumes`.
pub fn gateway_state_dir(home: &Path) -> Option<PathBuf> {
    gateway_state_dir_in(&names::current(), home)
}

/// The gateway's state folder under `home` and `names`: the first of the names' state folders under
/// `home/.local/state` that exists, else the first; None when it would sit under `/Volumes` (the gateway's refusal).
pub fn gateway_state_dir_in(names: &Names, home: &Path) -> Option<PathBuf> {
    let dir = first_existing(&home.join(".local/state"), names.state_roots);
    (!dir.starts_with("/Volumes")).then_some(dir)
}

/// The overlay's `reach.enabled` in `dir`: `Ok(None)` when there is no file or no key, `Err(why)` when the file fails a
/// check or the key is not a boolean.
pub fn read_enabled(dir: &Path) -> Result<Option<bool>, String> {
    let path = dir.join(OVERLAY_FILE);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("metadata: {}", error.kind())),
    };
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.mode() & 0o077 != 0 {
        return Err("readable by others (want 0600)".to_string());
    }
    if meta.len() > OVERLAY_MAX_BYTES {
        return Err(format!("larger than {OVERLAY_MAX_BYTES} bytes"));
    }
    let bytes = fs::read(&path).map_err(|error| format!("read: {}", error.kind()))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|error| format!("not the overlay's JSON (line {})", error.line()))?;
    let schema = value.get("schema").and_then(serde_json::Value::as_u64);
    if schema != Some(SCHEMA) {
        return Err(format!("schema is not {SCHEMA}"));
    }
    let fields = match value.get("fields") {
        None => return Ok(None),
        Some(serde_json::Value::Object(fields)) => fields,
        Some(_) => return Err("fields is not an object".to_string()),
    };
    match fields.get(OVERLAY_KEY) {
        None => Ok(None),
        Some(serde_json::Value::Bool(on)) => Ok(Some(*on)),
        Some(_) => Err(format!("{OVERLAY_KEY} is not true or false")),
    }
}

/// Where the helper's `enabled` came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// The config file's `[reach] enabled` (or its default, off).
    Toml,
    /// The Admin config overlay's `reach.enabled`.
    Overlay,
}

/// Apply the overlay's reading to `settings` (precedence: the overlay over the config file). Returns where `enabled`
/// came from and, when there is something to say, the one line to log: an unreadable overlay, or an overlay that
/// changed the config file's value (named by its file name, [`Names::config_file`]). Labels and booleans only; no path.
pub fn apply(
    settings: &mut HelperSettings,
    overlay: Result<Option<bool>, String>,
) -> (Source, Option<String>) {
    let toml = settings.enabled;
    let file = names::current().config_file;
    match overlay {
        Ok(None) => (Source::Toml, None),
        Ok(Some(on)) => {
            settings.enabled = on;
            let line = (on != toml).then(|| {
                format!(
                    "[reach] enabled = {on} from the Admin config overlay ({file} says {toml}); \
                     the overlay wins"
                )
            });
            (Source::Overlay, line)
        }
        Err(why) => (
            Source::Toml,
            Some(format!(
                "the Admin config overlay is unreadable ({why}); [reach] enabled stays {file}'s {toml}"
            )),
        ),
    }
}

/// [`apply`] with the overlay read from the gateway's state folder under `home` (none under `/Volumes`).
pub fn apply_from_home(settings: &mut HelperSettings, home: &Path) -> (Source, Option<String>) {
    let overlay = match gateway_state_dir(home) {
        Some(dir) => read_enabled(&dir),
        None => Ok(None),
    };
    apply(settings, overlay)
}

#[cfg(test)]
#[path = "settings_overlay_tests.rs"]
mod tests;
