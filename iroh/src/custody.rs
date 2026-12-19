//! Key custody at rest: the helper's iroh key lives as `secret.key.sealed`, never as a plain `secret.key`, once
//! sealing is on.
//!
//! iroh signs every handshake with an in-memory `SecretKey` (no signer trait), so custody means the key is
//! **sealed at rest** under hardware and unsealed once at start into process memory (iroh's `SecretKey` zeroizes on
//! drop). A [`Sealer`] turns a public reference stored in the envelope into a secret only the hardware can produce:
//!
//! | sealer | reference | secret | state |
//! |---|---|---|---|
//! | `yk-hmac` | the OTP slot and a random 32-byte challenge | the slot's HMAC-SHA1 response (20 bytes), through `ykman otp calculate` | the first hardware sealer |
//! | `yk-piv` | slot 9d, the card key's SHA-256, an ephemeral P-256 public key | the ECDH shared secret (32 bytes), from the card over PC/SC ([`crate::custody_piv`]) | The hardware sealer where the OTP interface is gated (macOS Input Monitoring) |
//! | `se` | the enclave key's SHA-256, an ephemeral P-256 public key | the ECDH shared secret (32 bytes), from this Mac's Secure Enclave through the Swift helper `vulpine-enclave` ([`crate::custody_se`]) | Built; app installs still start on `key_custody = "file"` |
//! | `fake` | a challenge | HMAC-SHA256 under an in-memory secret | compiled only in this crate's unit tests |
//!
//! **The envelope** (`secret.key.sealed`, 0600 JSON in the 0700 reach folder): a version, the sealer's word, the key's
//! public EndpointId (so `invite` needs no hardware), the reference, a random salt and nonce, and the 32-byte key under
//! ChaCha20-Poly1305 whose key is HKDF-SHA256(salt, the sealer's secret, info `vulpine-reach-seal:1` and the sealer's
//! word). The associated data binds the version, the sealer, the EndpointId, the reference and the salt, so none can be
//! swapped; an unsealed key whose public half is not the stored EndpointId is refused too.
//!
//! **Sealing always rotates**: [`Store::seal_fresh`] makes a fresh key inside the envelope, never the plain
//! one, and moves a plain `secret.key` aside (`secret.key.pre-seal-<unix seconds>`, still 0600, for the operator to
//! remove).
//!
//! **Migrating keeps the key**: [`Store::migrate_to_sealed`] seals the key this store
//! already serves (its plain file, or an envelope under another sealer) and removes the plain file, so the EndpointId
//! every device pinned stays and nothing re-pairs; [`Store::migrate_to_file`] is the way back (the owner-only plain
//! file again, the envelope moved aside). The price: a backup or a snapshot taken while the key was a
//! plain file still holds it, so `seal` (a fresh key, every device re-pairs) stays the stronger choice.
//!
//! **No fallback.** [`Store::unseal`] refuses when a plain `secret.key` sits beside the envelope, when there is no
//! envelope, when the sealer cannot answer (the YubiKey pulled: the kill switch) and when its answer opens nothing (the
//! wrong YubiKey). The host's `serve` exits 78 on each ([`EX_CONFIG`]); it never makes or reads a plain key while
//! `key_custody = "sealed"`.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use iroh::{EndpointId, SecretKey};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305, NONCE_LEN};
use ring::hkdf::{Salt, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::pairing::{hex, now_secs, unhex, Store, StoreError, ENDPOINT_ID_FILE, SECRET_FILE};
use crate::settings::{HelperSettings, KeyCustody};

/// The sealed key's file.
pub const SEALED_FILE: &str = "secret.key.sealed";
/// The envelope's format version.
pub const ENVELOPE_VERSION: u32 = 1;
/// The exit code a helper refuses with when its sealed key cannot be had (sysexits' `EX_CONFIG`; launchd's throttle
/// keeps it from a hot loop).
pub const EX_CONFIG: u8 = 78;
/// The YubiKey OTP slot the `yk-hmac` sealer uses (slot 1 usually holds the factory Yubico OTP credential).
pub const YK_SLOT: u8 = 2;
/// Where `ykman` is looked for when `[reach] helper_ykman` is unset: Homebrew's two prefixes. launchd's PATH is the
/// system's, so a bare name would never find it.
pub const YKMAN_PATHS: [&str; 2] = ["/opt/homebrew/bin/ykman", "/usr/local/bin/ykman"];

const DOMAIN: &[u8] = b"vulpine-reach-seal:1";
const CHALLENGE_LEN: usize = 32;
const SALT_LEN: usize = 32;

/// Which sealer an envelope names (the custody design's list).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealerKind {
    YkHmac,
    /// ECDH with the YubiKey's PIV slot 9d over the smart-card interface ([`crate::custody_piv`]).
    YkPiv,
    Se,
}

impl SealerKind {
    pub fn word(self) -> &'static str {
        match self {
            SealerKind::YkHmac => "yk-hmac",
            SealerKind::YkPiv => "yk-piv",
            SealerKind::Se => "se",
        }
    }

    pub fn from_word(word: &str) -> Option<SealerKind> {
        [SealerKind::YkHmac, SealerKind::YkPiv, SealerKind::Se]
            .into_iter()
            .find(|k| k.word() == word)
    }
}

/// Why a seal or an unseal failed. The words name no key, no challenge and no response.
#[derive(Debug)]
pub enum CustodyError {
    /// The sealer's hardware did not answer: the YubiKey is pulled, its tool is missing, or it refused.
    Absent(String),
    /// The sealer is not offered here (the Secure Enclave seam before its helper exists).
    Unavailable(&'static str),
    /// The hardware answered, but its answer does not open this envelope (another YubiKey, or a reprogrammed slot).
    WrongKey,
    /// `key_custody = "sealed"` and there is no envelope.
    NotSealed,
    /// A plain `secret.key` sits beside the envelope.
    PlainBeside,
    /// The custody setting (`setting`, `key_custody` or `brain_key_custody`) says `"file"` but the key is
    /// sealed under `sealer` and there is no plain file (a `migrate --to` whose config lines were not written).
    /// Serving would make a NEW key and change this host's identity, so it is refused.
    SealedUnderFile {
        setting: &'static str,
        sealer: String,
    },
    /// The envelope or the store could not be read or written.
    Store(StoreError),
    /// A migration with nothing to do, or one that cannot start (no key to move, the key already sealed that way).
    Refused(String),
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CustodyError::Absent(why) => write!(f, "reach is off: the sealing key is absent ({why})"),
            CustodyError::Unavailable(why) => f.write_str(why),
            CustodyError::WrongKey => f.write_str(
                "reach is off: the sealing key present does not open the sealed key (another YubiKey?)",
            ),
            CustodyError::NotSealed => f.write_str(
                "reach is off: the helper's key is not sealed; run `vulpine-reach seal --sealer yk-hmac` (key_custody = \"sealed\")",
            ),
            CustodyError::PlainBeside => f.write_str(
                "reach is off: a plain secret.key sits beside the sealed key; move it off this machine",
            ),
            CustodyError::SealedUnderFile { setting, sealer } => write!(
                f,
                "reach is off: the key is sealed under {sealer}, but [reach] {setting} says \"file\", and serving \
                 would make a new key every paired device would lose; set [reach] {setting} = \"sealed\" and \
                 sealer = \"{sealer}\", then restart the helper (or `vulpine-reach migrate --to file` puts the same \
                 key back in a file)"
            ),
            CustodyError::Store(err) => write!(f, "{err}"),
            CustodyError::Refused(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for CustodyError {}

impl From<StoreError> for CustodyError {
    fn from(err: StoreError) -> Self {
        CustodyError::Store(err)
    }
}

impl From<io::Error> for CustodyError {
    fn from(err: io::Error) -> Self {
        CustodyError::Store(StoreError::Io(err))
    }
}

/// A secret the hardware produced (wiped on drop).
pub type Secret = Zeroizing<Vec<u8>>;

/// The custody seam: hardware that turns a public reference into a secret only it can produce.
pub trait Sealer {
    /// The word the envelope names (`yk-hmac`, `se`; `fake` in tests).
    fn word(&self) -> &'static str;
    /// At seal time: a fresh public reference to store, and the secret it yields.
    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError>;
    /// At unseal time: the secret for a stored reference.
    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError>;
}

fn random<const N: usize>() -> Result<[u8; N], CustodyError> {
    let mut out = [0u8; N];
    SystemRandom::new()
        .fill(&mut out)
        .map_err(|_| CustodyError::Absent("the system random source failed".to_string()))?;
    Ok(out)
}

/// `yk-hmac`: HMAC-SHA1 challenge-response on a YubiKey OTP slot programmed with touch off, through the
/// system's `ykman` (`ykman otp calculate <slot> <challenge hex>`, which prints the response in hex) or
/// yubikey-personalization's `ykchalresp` (`ykchalresp -<slot> -x <challenge hex>`, end of life since 2026-02-19; for an
/// older host only), picked by the tool's file name. On macOS the HID call needs Input Monitoring for this process.
/// The challenge is public (it sits in the envelope); the response is read from the tool's stdout and never leaves
/// this process.
#[derive(Debug, Clone)]
pub struct YkHmac {
    tool: PathBuf,
    slot: u8,
}

impl YkHmac {
    /// The sealer with `tool` (an absolute path), on [`YK_SLOT`].
    pub fn new(tool: PathBuf) -> Self {
        Self {
            tool,
            slot: YK_SLOT,
        }
    }

    /// `[reach] helper_ykman` when set, else the first of [`YKMAN_PATHS`] that exists (else the first, which then
    /// reads as absent).
    pub fn located(configured: Option<PathBuf>) -> Self {
        let tool = configured.unwrap_or_else(|| {
            YKMAN_PATHS
                .iter()
                .map(PathBuf::from)
                .find(|p| p.is_file())
                .unwrap_or_else(|| PathBuf::from(YKMAN_PATHS[0]))
        });
        Self::new(tool)
    }

    fn respond(&self, challenge: &[u8]) -> Result<Secret, CustodyError> {
        let challenge = hex(challenge);
        let slot = self.slot.to_string();
        let ykchalresp = self.tool.file_name().is_some_and(|n| n == "ykchalresp");
        let args: Vec<String> = if ykchalresp {
            vec![format!("-{slot}"), "-x".to_string(), challenge]
        } else {
            vec!["otp".to_string(), "calculate".to_string(), slot, challenge]
        };
        let output = Command::new(&self.tool)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|err| match err.kind() {
                io::ErrorKind::NotFound => {
                    CustodyError::Absent(format!("{} is not installed", self.tool.display()))
                }
                kind => {
                    CustodyError::Absent(format!("{} did not start ({kind})", self.tool.display()))
                }
            })?;
        let stdout = Zeroizing::new(output.stdout);
        if !output.status.success() {
            return Err(CustodyError::Absent(
                "the YubiKey did not answer the challenge (unplugged, or slot 2 is not challenge-response)"
                    .to_string(),
            ));
        }
        let text = std::str::from_utf8(&stdout)
            .map_err(|_| CustodyError::Absent("the YubiKey's answer is unreadable".to_string()))?;
        let response = unhex(text.trim())
            .filter(|bytes| (16..=64).contains(&bytes.len()))
            .ok_or_else(|| {
                CustodyError::Absent("the YubiKey's answer is unreadable".to_string())
            })?;
        Ok(Zeroizing::new(response))
    }
}

impl Sealer for YkHmac {
    fn word(&self) -> &'static str {
        SealerKind::YkHmac.word()
    }

    fn enroll(&self) -> Result<(Vec<u8>, Secret), CustodyError> {
        let challenge = random::<CHALLENGE_LEN>()?;
        let secret = self.respond(&challenge)?;
        let mut reference = vec![self.slot];
        reference.extend_from_slice(&challenge);
        Ok((reference, secret))
    }

    fn recover(&self, reference: &[u8]) -> Result<Secret, CustodyError> {
        let Some((&slot, challenge)) = reference.split_first() else {
            return Err(CustodyError::Store(StoreError::Corrupt(SEALED_FILE)));
        };
        if !matches!(slot, 1 | 2) || challenge.len() != CHALLENGE_LEN {
            return Err(CustodyError::Store(StoreError::Corrupt(SEALED_FILE)));
        }
        let sealer = YkHmac {
            tool: self.tool.clone(),
            slot,
        };
        sealer.respond(challenge)
    }
}

/// `se`: a Secure Enclave P-256 key-agreement key behind the small Swift helper
/// `vulpine-enclave` ([`crate::custody_se`]).
pub use crate::custody_se::SecureEnclave;

/// `secret.key.sealed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u32,
    sealer: String,
    endpoint_id: String,
    reference: String,
    salt: String,
    nonce: String,
    sealed: String,
}

impl Envelope {
    /// The associated data: every field but the ciphertext, length-prefixed.
    fn aad(&self, reference: &[u8], salt: &[u8]) -> Vec<u8> {
        let mut aad = Vec::new();
        for part in [
            DOMAIN,
            &self.version.to_le_bytes(),
            self.sealer.as_bytes(),
            self.endpoint_id.as_bytes(),
            reference,
            salt,
        ] {
            aad.extend_from_slice(&(part.len() as u32).to_le_bytes());
            aad.extend_from_slice(part);
        }
        aad
    }
}

struct Len32;

impl ring::hkdf::KeyType for Len32 {
    fn len(&self) -> usize {
        32
    }
}

/// HKDF-SHA256(salt, secret, info = domain and sealer word) as a ChaCha20-Poly1305 key.
fn aead_key(salt: &[u8], secret: &[u8], sealer: &str) -> Result<LessSafeKey, CustodyError> {
    let corrupt = || CustodyError::Store(StoreError::Corrupt(SEALED_FILE));
    let prk = Salt::new(HKDF_SHA256, salt).extract(secret);
    let info = [DOMAIN, sealer.as_bytes()];
    let okm = prk.expand(&info, Len32).map_err(|_| corrupt())?;
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(key.as_mut()).map_err(|_| corrupt())?;
    let unbound = UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).map_err(|_| corrupt())?;
    Ok(LessSafeKey::new(unbound))
}

/// `key` sealed under `sealer` (the hardware asked once, at `enroll`): the envelope to write.
fn envelope_for(sealer: &dyn Sealer, key: &SecretKey) -> Result<Envelope, CustodyError> {
    let (reference, secret) = sealer.enroll()?;
    let salt = random::<SALT_LEN>()?;
    let nonce = random::<NONCE_LEN>()?;
    let mut envelope = Envelope {
        version: ENVELOPE_VERSION,
        sealer: sealer.word().to_string(),
        endpoint_id: key.public().to_string(),
        reference: hex(&reference),
        salt: hex(&salt),
        nonce: hex(&nonce),
        sealed: String::new(),
    };
    let aad = envelope.aad(&reference, &salt);
    let mut buf = Zeroizing::new(key.to_bytes().to_vec());
    aead_key(&salt, &secret, sealer.word())?
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(aad),
            &mut *buf,
        )
        .map_err(|_| CustodyError::Store(StoreError::Corrupt(SEALED_FILE)))?;
    envelope.sealed = hex(&buf);
    Ok(envelope)
}

/// What a migration did.
#[derive(Debug)]
pub struct Migrated {
    /// The key's public EndpointId, the same before and after (no device re-pairs).
    pub endpoint_id: EndpointId,
    /// Where the envelope was moved on the way back to a plain file.
    pub moved_aside: Option<PathBuf>,
}

/// What a seal did.
#[derive(Debug)]
pub struct Sealed {
    /// The fresh key's public EndpointId (every client and the brain re-pair to it).
    pub endpoint_id: EndpointId,
    /// Where a plain `secret.key` was moved, if there was one.
    pub moved_aside: Option<PathBuf>,
}

impl Store {
    /// True when this store holds a sealed key (fails closed on dangling symlinks or stat errors).
    pub fn is_sealed(&self) -> bool {
        match fs::symlink_metadata(self.dir().join(SEALED_FILE)) {
            Ok(_) => true,
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(_) => true,
        }
    }

    /// Seal a FRESH key under `sealer` (sealing always rotates). A plain `secret.key` is moved aside, an
    /// earlier envelope is replaced, and `endpoint.id` is rewritten to the new key's public half.
    pub fn seal_fresh(&self, sealer: &dyn Sealer) -> Result<Sealed, CustodyError> {
        let key = SecretKey::generate();
        let envelope = envelope_for(sealer, &key)?;

        let _lock = self.lock()?;
        self.write_json(SEALED_FILE, &envelope)?;
        let plain = self.dir().join(SECRET_FILE);
        let moved_aside = if plain.exists() {
            let aside = self
                .dir()
                .join(format!("{SECRET_FILE}.pre-seal-{}", now_secs()));
            fs::rename(&plain, &aside)?;
            fs::set_permissions(&aside, fs::Permissions::from_mode(0o600))?;
            Some(aside)
        } else {
            None
        };
        self.write_public_id(&key.public())?;
        Ok(Sealed {
            endpoint_id: key.public(),
            moved_aside,
        })
    }

    /// Seal the key this store already serves under `to`, keeping its EndpointId (nothing re-pairs). The
    /// key is the plain `secret.key`, or, when the store is sealed, the envelope's key unsealed with `from` (the sealer
    /// the envelope names). The plain file is removed (never moved aside: a copy would defeat the seal) and an earlier
    /// envelope is replaced. Nothing changes when a sealer cannot answer.
    pub fn migrate_to_sealed(
        &self,
        from: Option<&dyn Sealer>,
        to: &dyn Sealer,
    ) -> Result<Migrated, CustodyError> {
        let key = if self.is_sealed() {
            let (word, _) = self.sealed_reference()?.ok_or(CustodyError::NotSealed)?;
            if word == to.word() {
                return Err(CustodyError::Refused(format!(
                    "the key is already sealed under {word}; nothing to migrate"
                )));
            }
            let from = from.ok_or_else(|| {
                CustodyError::Refused(format!(
                    "the key is sealed under {word}, which cannot answer here"
                ))
            })?;
            self.unseal(from)?
        } else {
            self.plain_key()?.ok_or_else(|| {
                CustodyError::Refused(
                    "there is no key here to migrate; `seal` makes a fresh one".to_string(),
                )
            })?
        };
        let envelope = envelope_for(to, &key)?;

        let _lock = self.lock()?;
        self.write_json(SEALED_FILE, &envelope)?;
        let plain = self.dir().join(SECRET_FILE);
        if plain.exists() {
            fs::remove_file(&plain)?;
        }
        self.write_public_id(&key.public())?;
        Ok(Migrated {
            endpoint_id: key.public(),
            moved_aside: None,
        })
    }

    /// The way back: unseal with `from` and write the same key as the owner-only plain `secret.key`
    /// (0600, exclusive create), keeping its EndpointId. The envelope is moved aside
    /// (`secret.key.sealed.pre-file-<unix seconds>`, 0600); serving then needs `[reach] key_custody = "file"`.
    pub fn migrate_to_file(&self, from: &dyn Sealer) -> Result<Migrated, CustodyError> {
        if !self.is_sealed() {
            return Err(CustodyError::Refused(
                "the key is not sealed; it already lives in a plain file".to_string(),
            ));
        }
        let key = self.unseal(from)?;

        let _lock = self.lock()?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.dir().join(SECRET_FILE))?;
        let text = Zeroizing::new(format!("{}\n", hex(&key.to_bytes())));
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        let aside = self
            .dir()
            .join(format!("{SEALED_FILE}.pre-file-{}", now_secs()));
        fs::rename(self.dir().join(SEALED_FILE), &aside)?;
        fs::set_permissions(&aside, fs::Permissions::from_mode(0o600))?;
        self.write_public_id(&key.public())?;
        Ok(Migrated {
            endpoint_id: key.public(),
            moved_aside: Some(aside),
        })
    }

    /// The key under `key_custody = "file"` (`setting` names the custody key for the refusal's words): the
    /// plain `secret.key`, made on a fresh store's first start, but refused ([`CustodyError::SealedUnderFile`]) when
    /// the store's key is sealed and no plain file is there: a fresh key would silently change this host's identity.
    pub fn file_custody_key(&self, setting: &'static str) -> Result<SecretKey, CustodyError> {
        if !self.dir().join(SECRET_FILE).exists() {
            if let Some((sealer, _)) = self.sealed_reference()? {
                return Err(CustodyError::SealedUnderFile { setting, sealer });
            }
        }
        Ok(self.file_key()?)
    }

    /// The plain `secret.key`, None when there is none (never made here).
    fn plain_key(&self) -> Result<Option<SecretKey>, CustodyError> {
        let Some(text) = crate::pairing::read_private(&self.dir().join(SECRET_FILE))? else {
            return Ok(None);
        };
        let text = Zeroizing::new(text);
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
            unhex(text.trim())
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .ok_or(CustodyError::Store(StoreError::Corrupt(SECRET_FILE)))?,
        );
        Ok(Some(SecretKey::from_bytes(&bytes)))
    }

    /// The sealed key's public EndpointId, read without the hardware (what `invite` names).
    pub fn sealed_public_id(&self) -> Result<EndpointId, CustodyError> {
        let envelope = self.read_envelope()?.ok_or(CustodyError::NotSealed)?;
        envelope
            .endpoint_id
            .parse()
            .map_err(|_| CustodyError::Store(StoreError::Corrupt(SEALED_FILE)))
    }

    /// Unseal the helper's key with `sealer`, refusing every fallback (see the module doc).
    pub fn unseal(&self, sealer: &dyn Sealer) -> Result<SecretKey, CustodyError> {
        if self.dir().join(SECRET_FILE).exists() {
            return Err(CustodyError::PlainBeside);
        }
        let envelope = self.read_envelope()?.ok_or(CustodyError::NotSealed)?;
        let corrupt = || CustodyError::Store(StoreError::Corrupt(SEALED_FILE));
        if envelope.version != ENVELOPE_VERSION || envelope.sealer != sealer.word() {
            return Err(CustodyError::Absent(format!(
                "the key is sealed under {}, not {}",
                envelope.sealer,
                sealer.word()
            )));
        }
        let reference = unhex(&envelope.reference).ok_or_else(corrupt)?;
        let salt = unhex(&envelope.salt).ok_or_else(corrupt)?;
        let nonce: [u8; NONCE_LEN] = unhex(&envelope.nonce)
            .and_then(|n| n.try_into().ok())
            .ok_or_else(corrupt)?;
        let mut buf = Zeroizing::new(unhex(&envelope.sealed).ok_or_else(corrupt)?);
        let secret = sealer.recover(&reference)?;
        let aad = envelope.aad(&reference, &salt);
        let plain = aead_key(&salt, &secret, sealer.word())?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            )
            .map_err(|_| CustodyError::WrongKey)?;
        let bytes: Zeroizing<[u8; 32]> = Zeroizing::new(plain.try_into().map_err(|_| corrupt())?);
        let key = SecretKey::from_bytes(&bytes);
        if key.public().to_string() != envelope.endpoint_id {
            return Err(CustodyError::WrongKey);
        }
        Ok(key)
    }

    /// The envelope's sealer word and reference (both public), read without the hardware (what `custody doctor`
    /// compares with the card); None when nothing is sealed.
    pub fn sealed_reference(&self) -> Result<Option<(String, Vec<u8>)>, CustodyError> {
        let Some(envelope) = self.read_envelope()? else {
            return Ok(None);
        };
        let reference = unhex(&envelope.reference)
            .ok_or(CustodyError::Store(StoreError::Corrupt(SEALED_FILE)))?;
        Ok(Some((envelope.sealer, reference)))
    }

    fn read_envelope(&self) -> Result<Option<Envelope>, CustodyError> {
        match crate::pairing::read_private(&self.dir().join(SEALED_FILE))? {
            Some(text) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|_| CustodyError::Store(StoreError::Corrupt(SEALED_FILE))),
            None => Ok(None),
        }
    }

    /// Keep `endpoint.id` (0644) equal to `id`.
    pub(crate) fn write_public_id(&self, id: &EndpointId) -> Result<(), StoreError> {
        let path = self.dir().join(ENDPOINT_ID_FILE);
        let text = format!("{id}\n");
        if fs::read_to_string(&path).ok().as_deref() == Some(text.as_str()) {
            return Ok(());
        }
        let tmp = self.dir().join(format!(".{ENDPOINT_ID_FILE}.tmp"));
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// The sealer `kind` for `store`, with `[reach] helper_ykman` for `yk-hmac` and `helper_enclave` for `se` (`yk-piv`
/// reaches the card over PC/SC and needs no tool). The `se` handle is the store's own (`enclave.handle`), so the
/// helper's key and the brain's are two enclave keys.
pub fn sealer_for(kind: SealerKind, settings: &HelperSettings, store: &Store) -> Box<dyn Sealer> {
    match kind {
        SealerKind::YkHmac => Box::new(YkHmac::located(settings.ykman.clone())),
        SealerKind::YkPiv => Box::new(crate::custody_piv::YkPiv::system()),
        SealerKind::Se => Box::new(SecureEnclave::helper(settings.enclave.clone(), store.dir())),
    }
}

/// Where the helper's key lives, in plain words (`custody doctor`'s first line). `sealed_under` is the
/// envelope's sealer word, when there is an envelope.
pub fn key_words(custody: KeyCustody, sealed_under: Option<&str>) -> String {
    let words = match (custody, sealed_under) {
        (KeyCustody::File, _) => "kept in a file only your account on this Mac can read",
        (KeyCustody::Sealed, None) => {
            "not sealed yet, so reach will not start (`vulpine-reach migrate --to se` seals it)"
        }
        (KeyCustody::Sealed, Some("se")) => "sealed in this Mac's Secure Enclave",
        (KeyCustody::Sealed, Some("yk-piv")) => "sealed on your YubiKey (its smart-card slot)",
        (KeyCustody::Sealed, Some("yk-hmac")) => "sealed on your YubiKey",
        (KeyCustody::Sealed, Some(_)) => "sealed under a sealer this helper does not know",
    };
    format!("Reach key: {words}")
}

#[cfg(test)]
#[path = "custody_tests.rs"]
mod tests;
