//! The rollback of the paired list: rewrite it as version 1, for a binary from before roles, and keep the list as it was
//! beside it.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use super::file::{parse_paired, PairedFile, PairedFileV1, PairedV1};
use super::{now_secs, read_private, Grants, Paired, Role, Store, StoreError, PAIRED_FILE};

/// What a rewrite of the paired list as version 1 loses ([`Store::downgrade`]), by label.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Downgrade {
    /// Rows version 1 has no place for: a role other than client, a passkey, or one this build cannot read.
    pub dropped: Vec<String>,
    /// Clients whose grants are not the ones version 1 gives every row, and become them.
    pub regranted: Vec<String>,
    /// Where the list as it was is kept, once it was rewritten.
    pub kept: Option<PathBuf>,
}

impl Downgrade {
    fn of(file: &PairedFile) -> Self {
        let legacy = Grants::legacy_client();
        let (stay, go): (Vec<&Paired>, Vec<&Paired>) =
            file.rows.iter().partition(|row| fits_version_1(row));
        Self {
            dropped: go
                .iter()
                .map(|row| row.label.clone())
                .chain(file.skipped.iter().map(|row| row.label.clone()))
                .collect(),
            regranted: stay
                .iter()
                .filter(|row| row.grants != legacy)
                .map(|row| row.label.clone())
                .collect(),
            kept: None,
        }
    }
}

/// Whether a version 1 file can hold the row: a client a carrier key proves.
fn fits_version_1(row: &Paired) -> bool {
    row.role == Role::Client && row.passkey.is_none()
}

impl Store {
    /// What [`Store::downgrade`] would lose, by label. Changes nothing.
    pub fn downgrade_plan(&self) -> Result<Downgrade, StoreError> {
        Ok(Downgrade::of(&self.read_paired()?))
    }

    /// To undo: rewrite `paired.json` as version 1, which a binary from before roles reads, keeping only `client`
    /// rows that a carrier key proves (a passkey row would read there as a carrier key nobody holds). The list as it
    /// was stays beside the new one, for its owner alone. A version 1 file reads back here with today's grants and no
    /// attestation, so a narrowed client widens to them: this is the rollback, not a round trip.
    pub fn downgrade(&self) -> Result<Downgrade, StoreError> {
        let _lock = self.lock()?;
        let Some(was) = read_private(&self.dir.join(PAIRED_FILE))? else {
            return Ok(Downgrade::default());
        };
        let file = parse_paired(&was)?;
        let mut done = Downgrade::of(&file);
        let paired: Vec<PairedV1> = file
            .rows
            .into_iter()
            .filter(fits_version_1)
            .map(|p| PairedV1 {
                label: p.label,
                endpoint_id: p.endpoint_id,
                paired_at: p.paired_at,
                last_seen: p.last_seen,
            })
            .collect();
        done.kept = Some(self.keep_aside(PAIRED_FILE, &was)?);
        self.write_json(PAIRED_FILE, &PairedFileV1 { version: 1, paired })?;
        Ok(done)
    }

    /// Write `text`, what `name` held, to a new 0600 file beside it. An earlier copy is never written over.
    fn keep_aside(&self, name: &str, text: &str) -> Result<PathBuf, StoreError> {
        let now = now_secs();
        for n in 0..100 {
            let more = if n == 0 {
                String::new()
            } else {
                format!("-{n}")
            };
            let path = self.dir.join(format!("{name}.pre-downgrade-{now}{more}"));
            let made = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path);
            let mut file = match made {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            };
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            return Ok(path);
        }
        Err(io::Error::from(io::ErrorKind::AlreadyExists).into())
    }
}
