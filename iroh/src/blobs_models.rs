//! The `models` share preset, "models from my
//! gateway". The host's `blobs share --preset models` shares the gateway's models root as one pack, read-only, and
//! only the files the model manifest lists.
//!
//! - **Who decides what is listed** is the manifest's owner, the `vulpine` CLI: the preset reads
//!   `vulpine models list --json` (schema `vulpine.models-list.v1`, the same reply the Admin reads), so this crate
//!   parses no manifest of its own. Only rows whose state is `present` (on disk at the pinned size) are shared; a row
//!   missing, partial or at another size is counted and left out, and so is a file reused in place from outside the
//!   models root (a Hugging Face cache copy).
//! - **Names in the pack** are each file's path under the list's `base` (`<family>/<file>` in the app's layout,
//!   `<dir>/<file>` in `just models`' layout), the two layouts `vulpine models fetch --source folder` looks in.
//! - **Read-only**: the files are hard-linked (copied when a link cannot be made) into a staging folder the preset
//!   owns, and the helper's provider copies them into its store from there ([`super::Provider::share`]); nothing under
//!   the models root is written, moved or deleted, and the staging folder is removed after the share.
//! - **Trust**: the fetching side accepts a file only when its sha256 matches its own manifest's pin; the pack's
//!   BLAKE3 is the transport's check, not the acceptance check.

use std::path::{Path, PathBuf};

use serde_json::Value;

use super::{name_ok, BlobsError, MAX_FILES};

/// The schema of the reply the preset reads.
pub const LIST_SCHEMA: &str = "vulpine.models-list.v1";
/// The default label of the models pack.
pub const LABEL: &str = "models";
/// The staging folder's name under `<reach state>/blobs/` (removed after each share).
pub const STAGING: &str = "models-share";

/// What the manifest lists that is on disk under the models root.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Listed {
    /// The models root (or prefix) the list's paths sit under.
    pub base: PathBuf,
    /// Each shared file: its name in the pack and its pinned size.
    pub files: Vec<(String, u64)>,
    /// Rows left out because they are not on disk at their pin (`missing`, `partial`, `wrong_size`).
    pub not_present: usize,
    /// Rows left out because their file lives outside the models root (reused from a cache).
    pub outside: usize,
}

impl Listed {
    pub fn bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, (_, bytes)| acc.saturating_add(*bytes))
    }
}

/// Read `vulpine models list --json`'s reply.
pub fn listed(reply: &Value) -> Result<Listed, BlobsError> {
    if reply.get("schema").and_then(Value::as_str) != Some(LIST_SCHEMA) {
        return Err(BlobsError::Refused(format!(
            "the models list is not {LIST_SCHEMA}"
        )));
    }
    let base = reply
        .get("base")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .filter(|b| {
            b.is_absolute()
                && !b
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        })
        .ok_or_else(|| BlobsError::Refused("the models list names no absolute base".into()))?;
    let rows = reply
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| BlobsError::Refused("the models list has no models".into()))?;
    let mut out = Listed {
        base: base.clone(),
        ..Listed::default()
    };
    for row in rows {
        let state = row.get("state").and_then(Value::as_str).unwrap_or_default();
        if state == "reused" {
            out.outside += 1;
            continue;
        }
        if state != "present" {
            out.not_present += 1;
            continue;
        }
        let (Some(path), Some(bytes)) = (
            row.get("path").and_then(Value::as_str),
            row.get("bytes").and_then(Value::as_u64),
        ) else {
            return Err(BlobsError::Refused(
                "a models list row has no path or bytes".into(),
            ));
        };
        let Some(name) = Path::new(path)
            .strip_prefix(&base)
            .ok()
            .and_then(Path::to_str)
            .filter(|n| name_ok(n))
        else {
            out.outside += 1;
            continue;
        };
        // The same file under two groups (the codec) is shared once.
        if !out.files.iter().any(|(n, _)| n == name) {
            out.files.push((name.to_string(), bytes));
        }
    }
    if out.files.len() > MAX_FILES {
        return Err(BlobsError::Refused(format!("more than {MAX_FILES} files")));
    }
    out.files.sort();
    Ok(out)
}

fn io(err: impl std::fmt::Display) -> BlobsError {
    BlobsError::Io(err.to_string())
}

/// Build the staging folder `staging` holding exactly `listed`'s files from under its base: each a hard link (a copy
/// when the link cannot be made, as across volumes). A listed file that is not a regular file of its pinned size
/// (a symlink, a folder, a file that changed since the list) is refused and the staging folder removed.
pub fn stage(listed: &Listed, staging: &Path) -> Result<(), BlobsError> {
    if staging.file_name().and_then(|n| n.to_str()) != Some(STAGING) {
        return Err(BlobsError::Refused(format!(
            "the staging folder must be named {STAGING}"
        )));
    }
    let _stale = std::fs::remove_dir_all(staging);
    std::fs::create_dir_all(staging).map_err(io)?;
    let staged = listed.files.iter().try_for_each(|(name, bytes)| {
        let from = listed.base.join(name);
        let meta = std::fs::symlink_metadata(&from).map_err(io)?;
        if !meta.is_file() || meta.len() != *bytes {
            return Err(BlobsError::Refused(format!(
                "{name}: not a regular file of its pinned {bytes} bytes"
            )));
        }
        let to = staging.join(name);
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        if std::fs::hard_link(&from, &to).is_err() {
            std::fs::copy(&from, &to).map_err(io)?;
        }
        Ok(())
    });
    if staged.is_err() {
        let _gone = std::fs::remove_dir_all(staging);
    }
    staged
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn scratch(name: &str) -> PathBuf {
        crate::client::stand_in::sweep_scratch_once();
        let dir = PathBuf::from(".t").join(format!("bm{}-{name}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::path::absolute(dir).unwrap()
    }

    #[test]
    fn the_preset_lists_only_present_files_under_the_root() {
        let base = "/m/models";
        let reply = json!({
            "schema": LIST_SCHEMA,
            "base": base,
            "models": [
                {"id": "tts/a", "path": "/m/models/tts/a.gguf", "bytes": 3, "state": "present"},
                {"id": "tts-bank/a", "path": "/m/models/tts/a.gguf", "bytes": 3, "state": "present"},
                {"id": "parakeet/x", "path": "/m/models/parakeet/enc.mlmodelc/w.bin", "bytes": 5, "state": "present"},
                {"id": "kokoro/v", "path": "/m/models/kokoro/v.onnx", "bytes": 9, "state": "missing"},
                {"id": "kokoro/w", "path": "/m/models/kokoro/w.onnx", "bytes": 9, "state": "wrong_size"},
                {"id": "hf/c", "path": "/h/hub/models--o--r/snapshots/x/c.bin", "bytes": 2, "state": "reused"},
                {"id": "odd/o", "path": "/elsewhere/o.bin", "bytes": 2, "state": "present"},
            ],
        });
        let got = listed(&reply).unwrap();
        assert_eq!(got.base, PathBuf::from(base));
        assert_eq!(
            got.files,
            vec![
                ("parakeet/enc.mlmodelc/w.bin".to_string(), 5),
                ("tts/a.gguf".to_string(), 3)
            ]
        );
        assert_eq!((got.not_present, got.outside), (2, 2));
        assert_eq!(got.bytes(), 8);
        assert!(listed(&json!({"schema": "other", "base": base, "models": []})).is_err());
        assert!(listed(&json!({"schema": LIST_SCHEMA, "base": "rel", "models": []})).is_err());
    }

    #[test]
    fn staging_links_the_listed_files_and_leaves_the_root_untouched() {
        let root = scratch("stage");
        let base = root.join("models");
        for (name, body) in [
            ("tts/a.gguf", &b"abc"[..]),
            ("p/enc/w.bin", b"hello"),
            ("tts/unlisted.bin", b"zz"),
        ] {
            let path = base.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, body).unwrap();
        }
        let listed = Listed {
            base: base.clone(),
            files: vec![("p/enc/w.bin".into(), 5), ("tts/a.gguf".into(), 3)],
            ..Listed::default()
        };
        let staging = root.join("blobs").join(STAGING);
        stage(&listed, &staging).unwrap();
        assert_eq!(std::fs::read(staging.join("tts/a.gguf")).unwrap(), b"abc");
        assert_eq!(
            std::fs::read(staging.join("p/enc/w.bin")).unwrap(),
            b"hello"
        );
        assert!(
            !staging.join("tts/unlisted.bin").exists(),
            "only listed files"
        );
        assert!(
            base.join("tts/unlisted.bin").exists(),
            "the root is untouched"
        );

        // A file that changed size since the list is refused, and the staging folder goes.
        let changed = Listed {
            files: vec![("tts/a.gguf".into(), 4)],
            ..listed.clone()
        };
        assert!(matches!(
            stage(&changed, &staging),
            Err(BlobsError::Refused(_))
        ));
        assert!(!staging.exists());
        assert!(matches!(
            stage(&listed, &root.join("elsewhere")),
            Err(BlobsError::Refused(_))
        ));
        let _gone = std::fs::remove_dir_all(&root);
    }
}
