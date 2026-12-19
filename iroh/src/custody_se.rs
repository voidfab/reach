//! The `se` sealer: the helper's iroh key sealed under this Mac's Secure Enclave. The shape is `yk-piv`'s
//! ([`crate::custody_piv`]) with the enclave in place of the card.
//!
//! **Seal:** ask the enclave for its P-256 key-agreement key's public half (made on first use), make a fresh ephemeral
//! P-256 key on the host and run ECDH with it (ring). The 32-byte shared secret is the sealer's secret, which the
//! envelope's HKDF-SHA256 and ChaCha20-Poly1305 wrap as for every sealer ([`crate::custody`]). The reference stored in
//! the envelope is a format byte, the SHA-256 fingerprint of the enclave key's public half and the ephemeral public key
//! (all public). **Unseal:** read the enclave key's public half; a different fingerprint is
//! [`CustodyError::WrongKey`] and the enclave is never asked for an agreement; the same one is asked for the ECDH with
//! the stored ephemeral key. No enclave key: [`CustodyError::Absent`] (exit 78). No Secure Enclave at all (an Intel
//! Mac without a T2): [`CustodyError::Unavailable`].
//!
//! **The enclave** is reached through [`Enclave`], so the tests drive a fake one; on a Mac it is
//! [`EnclaveHelper`], the small Swift helper `vulpine-enclave` beside this binary in
//! the gateway app's bundle (`Contents/Helpers`), or at `[reach] helper_enclave`. The helper keeps CryptoKit's handle to the
//! key in `enclave.handle` (0600) in the store's own folder, so the helper's key and the brain's are two enclave keys.
//! The handle opens only in this Mac's enclave; it needs no keychain and no entitlement.
//!
//! **The trade-off, plainly:** the enclave key carries no user-presence flag (a launchd helper on a headless Mac can
//! answer no prompt), so any process running as this user can ask the helper for the agreement once the Mac has been
//! unlocked after boot. What it buys: the key never leaves the enclave, so a copied disk, a backup or a stolen
//! envelope opens nothing on any other Mac. There is no kill switch to pull: the rollback is `migrate --to file`, or
//! `[reach] key_custody = "file"`.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ring::agreement::{agree_ephemeral, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::custody::{CustodyError, Sealer, SealerKind, Secret, SEALED_FILE};
use crate::pairing::{hex, unhex, StoreError};

/// The Swift helper's file name, looked for beside this binary when `[reach] helper_enclave` is unset.
pub const HELPER_NAME: &str = "vulpine-enclave";
/// The helper's handle to the enclave key, in the store's folder.
pub const HANDLE_FILE: &str = "enclave.handle";
/// The helper's exit code when this Mac has no Secure Enclave (sysexits' `EX_UNAVAILABLE`).
pub const EX_NO_ENCLAVE: i32 = 69;

const REFERENCE_FORMAT: u8 = 1;
const POINT_LEN: usize = 65;
const FINGERPRINT_LEN: usize = 32;
const NO_ENCLAVE: &str = "this Mac has no Secure Enclave; keep key_custody = \"file\", or seal under a YubiKey (--sealer yk-piv)";

/// This Mac's Secure Enclave, as the `se` sealer needs it: one P-256 key-agreement key.
pub trait Enclave {
    /// The key's public half (a 65-byte uncompressed point), or None when there is no key yet.
    fn public_key(&self) -> Result<Option<Vec<u8>>, CustodyError>;
    /// Make the key (only when there is none) and return its public half.
    fn create(&self) -> Result<Vec<u8>, CustodyError>;
    /// ECDH with `peer` (a 65-byte uncompressed point): the 32-byte shared secret.
    fn agree(&self, peer: &[u8]) -> Result<Secret, CustodyError>;
}

fn fingerprint(public: &[u8]) -> [u8; FINGERPRINT_LEN] {
    let mut out = [0u8; FINGERPRINT_LEN];
    out.copy_from_slice(digest(&SHA256, public).as_ref());
    out
}

fn is_point(bytes: &[u8]) -> bool {
    bytes.len() == POINT_LEN && bytes[0] == 0x04
}

/// The envelope's reference for `se`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Reference {
    pub fingerprint: [u8; FINGERPRINT_LEN],
    pub ephemeral: Vec<u8>,
}

impl Reference {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![REFERENCE_FORMAT];
        out.extend_from_slice(&self.fingerprint);
        out.extend_from_slice(&self.ephemeral);
        out
    }

    pub fn parse(bytes: &[u8]) -> Option<Reference> {
        if bytes.len() != 1 + FINGERPRINT_LEN + POINT_LEN || bytes[0] != REFERENCE_FORMAT {
            return None;
        }
        let ephemeral = &bytes[1 + FINGERPRINT_LEN..];
        if !is_point(ephemeral) {
            return None;
        }
        let mut fingerprint = [0u8; FINGERPRINT_LEN];
        fingerprint.copy_from_slice(&bytes[1..1 + FINGERPRINT_LEN]);
        Some(Reference {
            fingerprint,
            ephemeral: ephemeral.to_vec(),
        })
    }
}

/// The `se` sealer.
pub struct SecureEnclave {
    enclave: Box<dyn Enclave>,
}

impl SecureEnclave {
    pub fn with_enclave(enclave: Box<dyn Enclave>) -> Self {
        Self { enclave }
    }

    /// The sealer over the Swift helper, its handle in `store_dir`.
    pub fn helper(configured: Option<PathBuf>, store_dir: &Path) -> Self {
        Self::with_enclave(Box::new(EnclaveHelper::located(configured, store_dir)))
    }

    /// Whether the enclave key's public half matches the envelope's reference (what `custody doctor` reads; no
    /// agreement is run). None when the reference is not an `se` one.
    pub fn matches(&self, reference: &[u8]) -> Result<Option<bool>, CustodyError> {
        let Some(reference) = Reference::parse(reference) else {
            return Ok(None);
        };
        Ok(Some(self.enclave.public_key()?.is_some_and(|public| {
            fingerprint(&public) == reference.fingerprint
        })))
    }

    /// The enclave key's public half, None when there is none (`custody doctor`).
    pub fn public_key(&self) -> Result<Option<Vec<u8>>, CustodyError> {
        self.enclave.public_key()
    }
}

impl Sealer for SecureEnclave {
    fn word(&self) -> &'static str {
        SealerKind::Se.word()
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let public = match self.enclave.public_key()? {
            Some(public) => public,
            None => self.enclave.create()?,
        };
        if !is_point(&public) {
            return Err(CustodyError::Absent(
                "the Secure Enclave's public key is unreadable".to_string(),
            ));
        }
        let rng = SystemRandom::new();
        let failed = || CustodyError::Absent("the host's key agreement failed".to_string());
        let ephemeral = EphemeralPrivateKey::generate(&ECDH_P256, &rng).map_err(|_| failed())?;
        let ephemeral_public = ephemeral.compute_public_key().map_err(|_| failed())?;
        let peer = UnparsedPublicKey::new(&ECDH_P256, public.as_slice());
        let secret = agree_ephemeral(ephemeral, &peer, |shared| Zeroizing::new(shared.to_vec()))
            .map_err(|_| failed())?;
        let reference = Reference {
            fingerprint: fingerprint(&public),
            ephemeral: ephemeral_public.as_ref().to_vec(),
        };
        Ok((reference.to_bytes(), secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        let reference = Reference::parse(reference)
            .ok_or(CustodyError::Store(StoreError::Corrupt(SEALED_FILE)))?;
        let public = self.enclave.public_key()?.ok_or_else(|| {
            CustodyError::Absent(
                "this Mac's enclave key is gone (enclave.handle is missing)".to_string(),
            )
        })?;
        if fingerprint(&public) != reference.fingerprint {
            return Err(CustodyError::WrongKey);
        }
        let secret = self.enclave.agree(&reference.ephemeral)?;
        if secret.len() != 32 {
            return Err(CustodyError::Absent(
                "the Secure Enclave's key agreement is unreadable".to_string(),
            ));
        }
        Ok(secret)
    }
}

/// One answer of the Swift helper (`{"ok":...}` on stdout).
#[derive(Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    public: Option<String>,
    #[serde(default)]
    shared: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

/// The Swift helper `vulpine-enclave`, run per call with `--key <handle> <verb>`.
#[derive(Debug, Clone)]
pub struct EnclaveHelper {
    tool: PathBuf,
    handle: PathBuf,
}

impl EnclaveHelper {
    pub fn new(tool: PathBuf, handle: PathBuf) -> Self {
        Self { tool, handle }
    }

    /// `[reach] helper_enclave` when set, else `vulpine-enclave` beside this binary (the gateway app's
    /// `Contents/Helpers`, or a host's install folder); the handle is `enclave.handle` in `store_dir`.
    pub fn located(configured: Option<PathBuf>, store_dir: &Path) -> Self {
        let tool = configured.unwrap_or_else(|| {
            std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(|dir| dir.join(HELPER_NAME)))
                .unwrap_or_else(|| PathBuf::from(HELPER_NAME))
        });
        Self::new(tool, store_dir.join(HANDLE_FILE))
    }

    fn run(&self, verb: &str, stdin: Option<&str>) -> Result<Reply, CustodyError> {
        let mut child = Command::new(&self.tool)
            .arg("--key")
            .arg(&self.handle)
            .arg(verb)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|err| match err.kind() {
                io::ErrorKind::NotFound => CustodyError::Absent(format!(
                    "the Secure Enclave helper {} is not installed",
                    self.tool.display()
                )),
                kind => CustodyError::Absent(format!(
                    "the Secure Enclave helper {} did not start ({kind})",
                    self.tool.display()
                )),
            })?;
        if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
            // A helper that exits before reading is read below as its answer; a broken pipe here is not the error.
            let _written = pipe.write_all(text.as_bytes());
        }
        let output = child.wait_with_output().map_err(|err| {
            CustodyError::Absent(format!(
                "the Secure Enclave helper did not answer ({})",
                err.kind()
            ))
        })?;
        let stdout = Zeroizing::new(output.stdout);
        let reply: Option<Reply> = serde_json::from_slice(&stdout).ok();
        if output.status.code() == Some(EX_NO_ENCLAVE)
            || reply.as_ref().and_then(|r| r.error.as_deref()) == Some("no-enclave")
        {
            return Err(CustodyError::Unavailable(NO_ENCLAVE));
        }
        let reply = reply.ok_or_else(|| {
            CustodyError::Absent("the Secure Enclave helper's answer is unreadable".to_string())
        })?;
        Ok(reply)
    }

    fn refused(reply: &Reply) -> CustodyError {
        // Only the helper's error word, never free text: it names no key or path.
        let word: String = reply
            .error
            .as_deref()
            .unwrap_or("unknown")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(32)
            .collect();
        CustodyError::Absent(format!("the Secure Enclave helper refused ({word})"))
    }

    fn public_from(reply: &Reply) -> Result<Vec<u8>, CustodyError> {
        reply
            .public
            .as_deref()
            .and_then(unhex)
            .filter(|p| is_point(p))
            .ok_or_else(|| {
                CustodyError::Absent("the Secure Enclave's public key is unreadable".to_string())
            })
    }
}

impl Enclave for EnclaveHelper {
    fn public_key(&self) -> Result<Option<Vec<u8>>, CustodyError> {
        let reply = self.run("public", None)?;
        if !reply.ok {
            return match reply.error.as_deref() {
                Some("no-key") => Ok(None),
                _ => Err(Self::refused(&reply)),
            };
        }
        Self::public_from(&reply).map(Some)
    }

    fn create(&self) -> Result<Vec<u8>, CustodyError> {
        let reply = self.run("create", None)?;
        if !reply.ok {
            return Err(Self::refused(&reply));
        }
        Self::public_from(&reply)
    }

    fn agree(&self, peer: &[u8]) -> Result<Secret, CustodyError> {
        let mut reply = self.run("agree", Some(&format!("{}\n", hex(peer))))?;
        if !reply.ok {
            return Err(match reply.error.as_deref() {
                Some("no-key") => CustodyError::Absent(
                    "this Mac's enclave key is gone (enclave.handle is missing)".to_string(),
                ),
                _ => Self::refused(&reply),
            });
        }
        let mut shared = reply.shared.take().unwrap_or_default();
        let secret = unhex(&shared).map(Zeroizing::new);
        shared.zeroize();
        secret.filter(|s| s.len() == 32).ok_or_else(|| {
            CustodyError::Absent("the Secure Enclave's key agreement is unreadable".to_string())
        })
    }
}

/// What `custody doctor` reads from the enclave for the `se` sealer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnclaveReport {
    pub lines: Vec<String>,
    pub ok: bool,
}

/// The enclave's half of `custody doctor`, read-only: whether the helper answers, whether it holds a key,
/// and whether that key is the one `reference` (the envelope's, when it is sealed under `se`) needs. No agreement is
/// run and no key, fingerprint or path is printed.
pub fn doctor(sealer: &SecureEnclave, reference: Option<&[u8]>) -> EnclaveReport {
    let mut lines = Vec::new();
    let ok = match sealer.public_key() {
        Err(CustodyError::Unavailable(_)) => {
            lines.push("enclave: this Mac has no Secure Enclave".to_string());
            false
        }
        Err(err) => {
            lines.push(format!("enclave: the helper did not answer ({err})"));
            false
        }
        Ok(None) => {
            lines.push(
                "enclave: no key yet (`vulpine-reach migrate --to se` makes one)".to_string(),
            );
            reference.is_none()
        }
        Ok(Some(_)) => {
            lines.push("enclave: answers, and holds a key".to_string());
            match reference.map(|r| sealer.matches(r)) {
                None => true,
                Some(Ok(Some(true))) => {
                    lines.push("enclave: its key is the one the sealed key needs".to_string());
                    true
                }
                Some(Ok(Some(false))) => {
                    lines.push(
                        "enclave: its key is not the one the sealed key needs (another Mac's envelope?)"
                            .to_string(),
                    );
                    false
                }
                Some(Ok(None)) => {
                    lines.push("envelope: its reference is unreadable".to_string());
                    false
                }
                Some(Err(err)) => {
                    lines.push(format!("enclave: the helper did not answer ({err})"));
                    false
                }
            }
        }
    };
    EnclaveReport { lines, ok }
}

#[cfg(test)]
#[path = "custody_se_tests.rs"]
pub(crate) mod tests;
