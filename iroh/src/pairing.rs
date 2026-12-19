//! The helper's state: its secret key, its one-use invitations and its
//! paired list, as owner-only files under `<state root>/reach/`, plus a client's record of the gateway it paired with.
//!
//! | file | holds | written by |
//! |---|---|---|
//! | `secret.key` | this endpoint's iroh secret key (hex), generated on first use, never printed; never made beside `secret.key.sealed` | [`Store::secret_key`] |
//! | `secret.key.sealed` | the helper's key sealed under hardware (see [`crate::custody`]) | [`Store::seal_fresh`] |
//! | `endpoint.id` | the public EndpointId (hex), 0644, for the relay's allow-list recipe | [`Store::secret_key`] |
//! | `invitations.json` | live invitations: label, role and grants, a BLAKE3 hash of the token (never the token), expiry | `invite`, a redeem |
//! | `paired.json` | `{label, endpoint_id, role, grants, attestation?, pre_custody?, paired_at, last_seen}` per paired key | a redeem, `revoke`, the accept rule |
//! | `gateway.json` | a client's paired gateway: label, endpoint id, relay URL | `pair` (client side) |
//!
//! Every file but `endpoint.id` is 0600, in a 0700 folder, written through a temporary file and a rename, and every read-modify-write
//! holds an exclusive lock on `.lock`, so the long-lived helper and a one-shot `invite`/`revoke` never lose a write.
//! Times are unix seconds. A key, a token or an endpoint id never reaches a log line: [`Paired`]'s public read is
//! [`PairedRow`], which carries only the label, the role, the grants' words and the times.
//!
//! **Versions.** `paired.json` is `version: 2` with its rows under `rows`, each with
//! a [`Role`] and its [`Grants`]. a binary from before roles reads `paired` and so fails to parse a version 2 file: it
//! reads it as
//! corrupt and refuses every key (fail closed), never as all-powerful clients. This reader reads a `version: 1` file
//! (`paired`) as `client` rows with today's grants ([`Grants::legacy_client`]) and writes version 2 on its first
//! write; any other version, an unknown field, or a row whose grants leave its role is corrupt (the whole file).
//! `invitations.json` moves the same way (`version: 2`, `pending`), so a binary from before roles cannot redeem a
//! role-bearing
//! invitation as a plain client. [`Store::downgrade`] writes a version 1 file back (client rows only) for a rollback.
//!
//! **Version 3 (custody).** Rows gain `attestation` (verified at pairing, [`crate::attest`]) and `pre_custody`.
//! Version 1 and 2 rows read as `pre_custody` (every row paired before custody re-pairs); a binary from before custody
//! reads a
//! version 3 file as corrupt and refuses every key.
//!
//! **A row this porter cannot read.** In a version 3 file such a row is skipped and every
//! other row is read; see [`file`]. [`Store::skipped`] names the skipped labels.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use iroh::{EndpointAddr, EndpointId, RelayUrl, SecretKey};
use serde::{Deserialize, Serialize};

use reach_core::passkey::{PairBlock, Passkey, Site};
use reach_core::PeerId;

use crate::attest::{needs_attestation, peer_id, AttestMode, AttestPolicy, Signed};
pub use crate::roles::{GrantError, Grants, Role};

/// How long an invitation lives (ten minutes).
pub const INVITE_TTL_SECS: u64 = 600;

/// An invitation's prefix and format version.
const INVITATION_PREFIX: &str = "vulpine-reach:1:";
/// Version 2 adds the helper's direct LAN addresses ([`crate::direct`]); minted only when there
/// are some, so an invitation without them stays version 1, which every older client reads.
const INVITATION_PREFIX_V2: &str = "vulpine-reach:2:";

/// The folder under the state root.
pub const REACH_DIR: &str = "reach";

pub(crate) const SECRET_FILE: &str = "secret.key";
/// This endpoint's public EndpointId (hex), 0644: what a relay allow-list recipe reads, never the secret.
pub const ENDPOINT_ID_FILE: &str = "endpoint.id";
const INVITATIONS_FILE: &str = "invitations.json";
const PAIRED_FILE: &str = "paired.json";
const GATEWAY_FILE: &str = "gateway.json";
const LOCK_FILE: &str = ".lock";
const MAX_STORE_BYTES: u64 = 4 * 1024 * 1024;

/// Unix seconds now.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Why a store call failed. The detail never carries a key, a token or an endpoint id.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// A file is readable by others than its owner: refused rather than used.
    Exposed(PathBuf),
    /// A file could not be parsed.
    Corrupt(&'static str),
    /// A label is empty, too long or carries other characters.
    BadLabel,
    /// The label is already paired (revoke it first).
    LabelTaken,
    /// An invitation's grants were refused (outside the role, unknown, or a tcp grant while attestation is off).
    Grant(GrantError),
    /// The helper's key is sealed: only its public id is read without the hardware, and no plain key is made.
    Sealed,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Io(err) => write!(f, "reach store: {err}"),
            StoreError::Exposed(path) => write!(
                f,
                "reach store: {} is readable by others; it must be 0600",
                path.display()
            ),
            StoreError::Corrupt(what) => write!(f, "reach store: {what} could not be read"),
            StoreError::BadLabel => write!(
                f,
                "a label is 1 to {MAX_LABEL} letters, digits, spaces, '-', '_' or '.'"
            ),
            StoreError::LabelTaken => write!(f, "that label is already paired; revoke it first"),
            StoreError::Grant(err) => write!(f, "{err}"),
            StoreError::Sealed => f.write_str(
                "this machine's reach key is sealed (secret.key.sealed); a plain key is never made beside it",
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(err: io::Error) -> Self {
        StoreError::Io(err)
    }
}

/// The paired row, its public read, a refused pairing's words and the label rule: the contract crate's,
/// re-exported so `reach_iroh::pairing` stays the path.
pub use reach_core::pairing::{
    lockout_if_removed, valid_label, Paired, PairedRow, Refusal, MAX_LABEL,
};

#[path = "pairing_file.rs"]
mod file;
pub use file::PAIRED_VERSION;
use file::{parse_paired, PairedFile, PairedFileV1, PairedV1, VersionProbe};

/// A one-use invitation token: 32 random bytes. Its `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct Token(pub [u8; 32]);

impl Token {
    pub fn generate() -> Self {
        // An ed25519 secret key is 32 bytes from the OS RNG (iroh-base's `SecretKey::generate`): reused as the
        // token's randomness so the crate takes no RNG dependency of its own.
        Token(SecretKey::generate().to_bytes())
    }

    pub(crate) fn hash_hex(&self) -> String {
        hex(blake3::hash(&self.0).as_bytes())
    }
}

impl fmt::Debug for Token {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Token(..)")
    }
}

/// What the operator hands a client: the token and the gateway's address (its EndpointId and home relay). Printed
/// once by `invite`; `Debug` is redacted so it cannot reach a log by accident.
#[derive(Clone, PartialEq, Eq)]
pub struct Invitation {
    pub token: Token,
    pub gateway: EndpointAddr,
}

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invitation(..)")
    }
}

/// `vulpine-reach:1:<token hex>:<endpoint id>:<relay url, or empty>`, or, with direct addresses, when the gateway's address carries
/// IPv4 addresses (`invite` puts only private LAN ones there, [`crate::direct::lan_only`]), `vulpine-reach:2:<token hex>:<endpoint id>:<a.b.c.d-port,...>:<relay url, or empty>`.
impl fmt::Display for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let relay = self
            .gateway
            .relay_urls()
            .next()
            .map(|url| url.to_string())
            .unwrap_or_default();
        let token = hex(&self.token.0);
        let id = self.gateway.id;
        let direct = crate::direct::v4_only(self.gateway.ip_addrs());
        if direct.is_empty() {
            write!(f, "{INVITATION_PREFIX}{token}:{id}:{relay}")
        } else {
            let direct = crate::direct::encode(&direct);
            write!(f, "{INVITATION_PREFIX_V2}{token}:{id}:{direct}:{relay}")
        }
    }
}

impl FromStr for Invitation {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const BAD: &str = "not a vulpine-reach invitation";
        let text = text.trim();
        let (rest, fields) = match text.strip_prefix(INVITATION_PREFIX) {
            Some(rest) => (rest, 3),
            None => (text.strip_prefix(INVITATION_PREFIX_V2).ok_or(BAD)?, 4),
        };
        let mut parts = rest.splitn(fields, ':');
        let token = parts.next().and_then(unhex32).ok_or(BAD)?;
        let id: EndpointId = parts.next().ok_or(BAD)?.parse().map_err(|_| BAD)?;
        let direct = if fields == 4 {
            crate::direct::decode(parts.next().ok_or(BAD)?).ok_or(BAD)?
        } else {
            Vec::new()
        };
        let relay = parts.next().ok_or(BAD)?;
        let mut gateway = EndpointAddr::new(id);
        if !relay.is_empty() {
            let url: RelayUrl = relay.parse().map_err(|_| BAD)?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(BAD);
            }
            gateway = gateway.with_relay_url(url);
        }
        for addr in direct {
            gateway = gateway.with_ip_addr(addr.into());
        }
        Ok(Invitation {
            token: Token(token),
            gateway,
        })
    }
}

/// The invitations file's version (unchanged since roles).
const INVITATIONS_VERSION: u32 = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    label: String,
    token_hash: String,
    expires_at: u64,
    role: Role,
    grants: Grants,
    /// The invitation is for a passkey, and only a passkey redeems it. Absent from every other
    /// invitation, so a file with none reads as it always did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    passkey: Option<PasskeyAsk>,
}

/// What a passkey invitation fixes for the row it will make: the site the passkey is bound to, and whether each
/// connect must show user verification. The operator's choice at mint, never the client's.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyAsk {
    rp_id: String,
    origin: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    verify: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvitationsFile {
    version: u32,
    pending: Vec<Pending>,
}

impl Default for InvitationsFile {
    fn default() -> Self {
        InvitationsFile {
            version: INVITATIONS_VERSION,
            pending: Vec::new(),
        }
    }
}

/// The first `invitations.json`: an invitation minted then is redeemed now as a new `client` (no tcp: ssh needs an
/// attested row).
#[derive(Debug, Deserialize)]
struct InvitationsFileV1 {
    invitations: Vec<PendingV1>,
}

#[derive(Debug, Deserialize)]
struct PendingV1 {
    label: String,
    token_hash: String,
    expires_at: u64,
}

fn parse_invitations(text: &str) -> Result<InvitationsFile, StoreError> {
    const BAD: StoreError = StoreError::Corrupt(INVITATIONS_FILE);
    let probe: VersionProbe = serde_json::from_str(text).map_err(|_| BAD)?;
    let file = match probe.version {
        1 => {
            let file: InvitationsFileV1 = serde_json::from_str(text).map_err(|_| BAD)?;
            InvitationsFile {
                version: INVITATIONS_VERSION,
                pending: file
                    .invitations
                    .into_iter()
                    .map(|i| Pending {
                        label: i.label,
                        token_hash: i.token_hash,
                        expires_at: i.expires_at,
                        role: Role::Client,
                        grants: Grants::for_role(Role::Client),
                        passkey: None,
                    })
                    .collect(),
            }
        }
        INVITATIONS_VERSION => serde_json::from_str(text).map_err(|_| BAD)?,
        _ => return Err(BAD),
    };
    for pending in &file.pending {
        if !valid_label(&pending.label) || unhex32(&pending.token_hash).is_none() {
            return Err(BAD);
        }
    }
    Ok(file)
}

/// A client's record of the gateway it paired with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct GatewayFile {
    version: u32,
    label: String,
    endpoint_id: String,
    relay_url: Option<String>,
    /// The gateway's direct LAN addresses from a version 2 invitation (`a.b.c.d-port`), dialed beside the relay;
    /// absent from a file written before them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    direct: String,
}

/// The reach folder under a state root.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    /// Open (creating, 0700) `<state_root>/reach`.
    pub fn open(state_root: &Path) -> Result<Self, StoreError> {
        Self::open_dir(state_root.join(REACH_DIR))
    }

    /// Open (creating, 0700) the reach folder itself.
    pub fn open_dir(dir: PathBuf) -> Result<Self, StoreError> {
        if let Ok(meta) = fs::symlink_metadata(&dir) {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "reach store path must be a regular directory",
                )
                .into());
            }
        }
        fs::create_dir_all(&dir)?;
        let meta = fs::symlink_metadata(&dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reach store path must be a regular directory",
            )
            .into());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The control socket the running helper listens on.
    pub fn control_socket(&self) -> PathBuf {
        self.dir.join("ctl.sock")
    }

    /// This endpoint's long-lived secret key: read from `secret.key`, or generated and written (0600, exclusive
    /// create) on first use. A key file readable by others is refused, and so is a store whose key is sealed: a
    /// plain key is never made beside an envelope ([`StoreError::Sealed`]).
    pub fn secret_key(&self) -> Result<SecretKey, StoreError> {
        let _lock = self.lock()?;
        if self.is_sealed() {
            return Err(StoreError::Sealed);
        }
        let key = self.load_or_make_key()?;
        self.write_public_id(&key.public())?;
        Ok(key)
    }

    /// The plain-file key even when an envelope exists: `[reach] key_custody = "file"`, the explicit rollback,
    /// which leaves the envelope on disk unused.
    pub fn file_key(&self) -> Result<SecretKey, StoreError> {
        let _lock = self.lock()?;
        let key = self.load_or_make_key()?;
        self.write_public_id(&key.public())?;
        Ok(key)
    }

    fn load_or_make_key(&self) -> Result<SecretKey, StoreError> {
        let path = self.dir.join(SECRET_FILE);
        match read_private(&path)? {
            Some(text) => {
                let bytes = unhex32(text.trim()).ok_or(StoreError::Corrupt(SECRET_FILE))?;
                Ok(SecretKey::from_bytes(&bytes))
            }
            None => {
                let key = SecretKey::generate();
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path)?;
                file.write_all(format!("{}\n", hex(&key.to_bytes())).as_bytes())?;
                file.sync_all()?;
                Ok(key)
            }
        }
    }

    /// Mint a one-use `client` invitation for `label` with a new client's grants ([`Grants::for_role`]).
    pub fn mint(&self, label: &str, now: u64) -> Result<Token, StoreError> {
        self.mint_as(label, Role::Client, Grants::for_role(Role::Client), now)
    }

    /// [`Store::mint_with`] under `[reach] attest = "sensitive"` (the default).
    pub fn mint_as(
        &self,
        label: &str,
        role: Role,
        grants: Grants,
        now: u64,
    ) -> Result<Token, StoreError> {
        self.mint_with(label, role, grants, AttestMode::Sensitive, now)
    }

    /// Mint a one-use invitation for `label`, live for [`INVITE_TTL_SECS`] from `now`; the key that redeems it gets
    /// exactly `role` and `grants` (a role is never chosen by the client). Only its hash is stored; the caller
    /// prints the token once. A label already paired is refused, and so are grants outside the role. A
    /// `vulpine/tcp/1` grant is minted only while attestation is on (ssh needs an attested row); the redeem
    /// then requires the attestation.
    pub fn mint_with(
        &self,
        label: &str,
        role: Role,
        grants: Grants,
        mode: AttestMode,
        now: u64,
    ) -> Result<Token, StoreError> {
        self.mint_inner(label, role, grants, mode, None, now)
    }

    /// Mint a one-use `client` invitation that only a passkey redeems, through a door. The row it
    /// makes is bound to `site` (the page the invitation's link is put on) and asks for user verification at each
    /// connect when `verify`. A passkey row is an ordinary client row: it holds a new client's grants and no
    /// sensitive one, since no attestation is read for it.
    pub fn mint_passkey(
        &self,
        label: &str,
        site: &Site,
        verify: bool,
        now: u64,
    ) -> Result<Token, StoreError> {
        let ask = PasskeyAsk {
            rp_id: site.rp_id.clone(),
            origin: site.origin.clone(),
            verify,
        };
        let grants = Grants::for_role(Role::Client);
        self.mint_inner(
            label,
            Role::Client,
            grants,
            AttestMode::Sensitive,
            Some(ask),
            now,
        )
    }

    fn mint_inner(
        &self,
        label: &str,
        role: Role,
        grants: Grants,
        mode: AttestMode,
        passkey: Option<PasskeyAsk>,
        now: u64,
    ) -> Result<Token, StoreError> {
        if !valid_label(label) {
            return Err(StoreError::BadLabel);
        }
        grants.check(role).map_err(StoreError::Grant)?;
        if (grants.opens_tcp()
            || grants.delegates_tcp()
            || grants.carries_any()
            || grants.relays_doors())
            && mode == AttestMode::Off
        {
            return Err(StoreError::Grant(GrantError::NeedsAttestation));
        }
        let _lock = self.lock()?;
        if self.read_paired()?.holds_label(label) {
            return Err(StoreError::LabelTaken);
        }
        let token = Token::generate();
        let mut file = self.read_invitations()?;
        file.pending.retain(|i| i.expires_at > now);
        file.pending.push(Pending {
            label: label.to_string(),
            token_hash: token.hash_hex(),
            expires_at: now.saturating_add(INVITE_TTL_SECS),
            role,
            grants,
            passkey,
        });
        self.write_json(INVITATIONS_FILE, &file)?;
        Ok(token)
    }

    /// [`Store::redeem_with`] with no attestation offered, under `sensitive`: a plain client invitation pairs; a
    /// sensitive one is refused.
    pub fn redeem(&self, token: &Token, client: EndpointId, now: u64) -> Result<String, Refusal> {
        self.redeem_with(token, client, &[], None, &AttestPolicy::sensitive(), now)
    }

    /// Spend `token` for the client key `client`: the invitation is removed whatever happens next, and on success
    /// the client joins the paired list under the invitation's label. `offered` is the attestation over `statement`,
    /// checked against `policy` for the invitation's role and grants before the row is written. Returns the
    /// label.
    pub fn redeem_with(
        &self,
        token: &Token,
        client: EndpointId,
        statement: &[u8],
        offered: Option<&Signed>,
        policy: &AttestPolicy,
        now: u64,
    ) -> Result<String, Refusal> {
        let _lock = self.lock().map_err(|_| Refusal::Store)?;
        let pending = self.spend(token, now)?;
        // An invitation minted for a passkey makes a passkey row and no other.
        if pending.passkey.is_some() {
            return Err(Refusal::PasskeyNeeded);
        }
        // An ssh row needs an attestation even if attestation was turned off after the mint: no unattested tcp row is
        // ever written.
        if policy.mode == AttestMode::Off
            && (pending.grants.opens_tcp()
                || pending.grants.delegates_tcp()
                || pending.grants.carries_any()
                || pending.grants.relays_doors())
        {
            return Err(Refusal::AttestationNeeded);
        }
        policy.check(pending.role, &pending.grants, client, statement, offered)?;
        let mut paired = self.read_paired().map_err(|_| Refusal::Store)?;
        let id = client.to_string();
        // One label per key and one key per label.
        if paired.holds(&pending.label, &id) {
            return Err(Refusal::AlreadyPaired);
        }
        paired.rows.push(Paired {
            label: pending.label.clone(),
            endpoint_id: id,
            role: pending.role,
            grants: pending.grants,
            attestation: offered.map(|signed| signed.stored(now)),
            passkey: None,
            pre_custody: false,
            paired_at: now,
            last_seen: now,
        });
        self.write_json(PAIRED_FILE, &paired)
            .map_err(|_| Refusal::Store)?;
        Ok(pending.label)
    }

    /// Take the invitation `token` names off the list, whatever happens next. The caller holds the store's lock.
    fn spend(&self, token: &Token, now: u64) -> Result<Pending, Refusal> {
        let mut invitations = self.read_invitations().map_err(|_| Refusal::Store)?;
        let hash = token.hash_hex();
        let hash_bytes = hash.as_bytes();
        let mut found = None;
        for (idx, item) in invitations.pending.iter().enumerate() {
            let cand = item.token_hash.as_bytes();
            let mut diff = (cand.len() ^ hash_bytes.len()) as u8;
            for (a, b) in cand.iter().zip(hash_bytes.iter()) {
                diff |= a ^ b;
            }
            if diff == 0 && found.is_none() {
                found = Some(idx);
            }
        }
        let Some(at) = found else {
            return Err(Refusal::Unknown);
        };
        let pending = invitations.pending.remove(at);
        invitations.pending.retain(|i| i.expires_at > now);
        self.write_json(INVITATIONS_FILE, &invitations)
            .map_err(|_| Refusal::Store)?;
        if pending.expires_at <= now {
            return Err(Refusal::Expired);
        }
        Ok(pending)
    }

    /// Spend `token` for the passkey in `block`. The invitation must have been minted for a passkey
    /// ([`Store::mint_passkey`]); the row's key is the SHA-256 of the passkey's public key, and its site and policy
    /// are the invitation's. No attestation is read, so a role or grant that needs one is refused even
    /// with attestation off. Returns the label.
    pub fn redeem_passkey(
        &self,
        token: &Token,
        block: &PairBlock,
        now: u64,
    ) -> Result<String, Refusal> {
        let _lock = self.lock().map_err(|_| Refusal::Store)?;
        let pending = self.spend(token, now)?;
        let Some(ask) = &pending.passkey else {
            return Err(Refusal::PasskeyOff);
        };
        if needs_attestation(pending.role, &pending.grants) {
            return Err(Refusal::AttestationNeeded);
        }
        let site = Site {
            rp_id: ask.rp_id.clone(),
            origin: ask.origin.clone(),
        };
        let id = reach_core::passkey::peer_of(&block.point).to_string();
        let mut paired = self.read_paired().map_err(|_| Refusal::Store)?;
        if paired.holds(&pending.label, &id) {
            return Err(Refusal::AlreadyPaired);
        }
        paired.rows.push(Paired {
            label: pending.label.clone(),
            endpoint_id: id,
            role: pending.role,
            grants: pending.grants,
            attestation: None,
            passkey: Some(Passkey::new(block, &site, ask.verify)),
            pre_custody: false,
            paired_at: now,
            last_seen: now,
        });
        self.write_json(PAIRED_FILE, &paired)
            .map_err(|_| Refusal::Store)?;
        Ok(pending.label)
    }

    /// The paired list as stored (with keys; the helper's own use).
    pub fn paired(&self) -> Result<Vec<Paired>, StoreError> {
        Ok(self.read_paired()?.rows)
    }

    /// The labels of the rows this porter skipped, because a newer one wrote them with grants
    /// it cannot read. Their keys are not paired here. Labels only.
    pub fn skipped(&self) -> Result<Vec<String>, StoreError> {
        let file = self.read_paired()?;
        Ok(file.skipped.into_iter().map(|s| s.label).collect())
    }

    /// The row the carrier key `client` is paired under, if it is (the accept rule's read on a carrier). A passkey
    /// row is never returned: its key is a hash that no carrier handshake proves, so nothing that names a carrier
    /// key (the gate, the relay's allow rule, a forwarder's question, a delegation's signer) can reach one.
    pub fn row_of(&self, client: EndpointId) -> Result<Option<Paired>, StoreError> {
        Ok(self
            .row_of_peer(&peer_id(client))?
            .filter(|row| row.passkey.is_none()))
    }

    /// The row `peer` names, whichever way it is proved (a door's read).
    pub fn row_of_peer(&self, peer: &PeerId) -> Result<Option<Paired>, StoreError> {
        let id = peer.to_string();
        Ok(self.paired()?.into_iter().find(|p| p.endpoint_id == id))
    }

    /// To undo: rewrite `paired.json` as version 1, which a binary from before roles reads, keeping only `client`
    /// rows that a
    /// carrier key proves (a passkey row would read there as a carrier key nobody holds). Returns
    /// how many rows were dropped. A version 1 file reads back here with today's grants, so a narrowed client widens
    /// to them: this is the rollback, not a round trip.
    pub fn downgrade(&self) -> Result<usize, StoreError> {
        let _lock = self.lock()?;
        let file = self.read_paired()?;
        // A skipped row is dropped too: a version 1 file has nowhere to keep it.
        let before = file.rows.len() + file.skipped.len();
        let paired: Vec<PairedV1> = file
            .rows
            .into_iter()
            .filter(|p| p.role == Role::Client && p.passkey.is_none())
            .map(|p| PairedV1 {
                label: p.label,
                endpoint_id: p.endpoint_id,
                paired_at: p.paired_at,
                last_seen: p.last_seen,
            })
            .collect();
        let dropped = before - paired.len();
        self.write_json(PAIRED_FILE, &PairedFileV1 { version: 1, paired })?;
        Ok(dropped)
    }

    /// The paired list's public rows: labels and times, no keys.
    pub fn paired_rows(&self) -> Result<Vec<PairedRow>, StoreError> {
        Ok(self.paired()?.iter().map(PairedRow::from).collect())
    }

    /// [`Store::paired_rows`] with each custody word read against `policy`'s pins, so a row the admit re-check
    /// would refuse reads `unpinned`.
    pub fn paired_rows_under(&self, policy: &AttestPolicy) -> Result<Vec<PairedRow>, StoreError> {
        Ok(self
            .paired()?
            .iter()
            .map(|row| PairedRow::under(row, policy))
            .collect())
    }

    /// The label `client` is paired under, if it is.
    pub fn label_of(&self, client: EndpointId) -> Result<Option<String>, StoreError> {
        Ok(self.row_of(client)?.map(|p| p.label))
    }

    /// Record that `client` was just seen (the accept rule's write; a missing key is a no-op).
    pub fn touch(&self, client: EndpointId, now: u64) -> Result<(), StoreError> {
        self.touch_peer(&peer_id(client), now)
    }

    /// [`Store::touch`] for a key named as a door names it.
    pub fn touch_peer(&self, peer: &PeerId, now: u64) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let mut file = self.read_paired()?;
        let id = peer.to_string();
        let mut changed = false;
        for p in file.rows.iter_mut().filter(|p| p.endpoint_id == id) {
            p.last_seen = now;
            changed = true;
        }
        if changed {
            self.write_json(PAIRED_FILE, &file)?;
        }
        Ok(())
    }

    /// Remove `label` from the paired list; returns the removed key, or None when the label was not paired. The
    /// key is the contract's id: a passkey row's is a hash, not a carrier key.
    pub fn revoke(&self, label: &str) -> Result<Option<PeerId>, StoreError> {
        let _lock = self.lock()?;
        let mut file = self.read_paired()?;
        // A skipped row is revoked as any other: its label and key are all this porter needs of it.
        let removed = if let Some(at) = file.rows.iter().position(|p| p.label == label) {
            file.rows.remove(at).endpoint_id
        } else if let Some(at) = file.skipped.iter().position(|s| s.label == label) {
            file.skipped.remove(at).endpoint_id
        } else {
            return Ok(None);
        };
        self.write_json(PAIRED_FILE, &file)?;
        let id = removed
            .parse()
            .map_err(|_| StoreError::Corrupt(PAIRED_FILE))?;
        Ok(Some(id))
    }

    /// Client side: remember the gateway this client paired with.
    pub fn save_gateway(&self, label: &str, gateway: &EndpointAddr) -> Result<(), StoreError> {
        if !valid_label(label) {
            return Err(StoreError::Corrupt(GATEWAY_FILE));
        }
        let _lock = self.lock()?;
        let file = GatewayFile {
            version: 1,
            label: label.to_string(),
            endpoint_id: gateway.id.to_string(),
            relay_url: gateway.relay_urls().next().map(|u| u.to_string()),
            direct: crate::direct::encode(&crate::direct::v4_only(gateway.ip_addrs())),
        };
        self.write_json(GATEWAY_FILE, &file)
    }

    /// Client side: the gateway this client paired with, and the label it was paired under.
    pub fn gateway(&self) -> Result<Option<(String, EndpointAddr)>, StoreError> {
        let Some(text) = read_private(&self.dir.join(GATEWAY_FILE))? else {
            return Ok(None);
        };
        let file: GatewayFile =
            serde_json::from_str(&text).map_err(|_| StoreError::Corrupt(GATEWAY_FILE))?;
        if file.version != 1 || !valid_label(&file.label) {
            return Err(StoreError::Corrupt(GATEWAY_FILE));
        }
        let id: EndpointId = file
            .endpoint_id
            .parse()
            .map_err(|_| StoreError::Corrupt(GATEWAY_FILE))?;
        let mut addr = EndpointAddr::new(id);
        if let Some(url) = file.relay_url {
            let url: RelayUrl = url.parse().map_err(|_| StoreError::Corrupt(GATEWAY_FILE))?;
            if !reach_core::pairing::relay_scheme_ok(url.scheme(), url.host_str()) {
                return Err(StoreError::Corrupt(GATEWAY_FILE));
            }
            addr = addr.with_relay_url(url);
        }
        if !file.direct.is_empty() {
            let direct =
                crate::direct::decode(&file.direct).ok_or(StoreError::Corrupt(GATEWAY_FILE))?;
            for one in direct {
                addr = addr.with_ip_addr(one.into());
            }
        }
        Ok(Some((file.label, addr)))
    }

    pub(crate) fn lock(&self) -> io::Result<File> {
        use std::os::unix::fs::MetadataExt as _;
        let path = self.dir.join(LOCK_FILE);
        let pre = match fs::symlink_metadata(&path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "reach lock path must be a regular file",
                    ));
                }
                Some((meta.dev(), meta.ino()))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(err),
        };
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() || pre.is_some_and(|id| id != (meta.dev(), meta.ino())) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "reach lock path must be a regular file",
            ));
        }
        file.lock()?;
        Ok(file)
    }

    /// Any version this reader knows (a write after this read writes [`PAIRED_VERSION`]).
    fn read_paired(&self) -> Result<PairedFile, StoreError> {
        match read_private(&self.dir.join(PAIRED_FILE))? {
            Some(text) => parse_paired(&text),
            None => Ok(PairedFile::default()),
        }
    }

    fn read_invitations(&self) -> Result<InvitationsFile, StoreError> {
        match read_private(&self.dir.join(INVITATIONS_FILE))? {
            Some(text) => parse_invitations(&text),
            None => Ok(InvitationsFile::default()),
        }
    }

    /// Write `value` as `name` through a 0600 temporary file and a rename (a reader never sees half a file).
    pub fn write_json<T: Serialize>(&self, name: &str, value: &T) -> Result<(), StoreError> {
        let text = serde_json::to_string_pretty(value).map_err(|_| StoreError::Corrupt("json"))?;
        let tmp = self.dir.join(format!(".{name}.tmp"));
        if fs::symlink_metadata(&tmp).is_ok() {
            fs::remove_file(&tmp)?;
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(text.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        fs::rename(&tmp, self.dir.join(name))?;
        Ok(())
    }
}

/// How many times [`read_private`] reads again when the name moved to a new file between its check and its open.
const MOVED_RETRIES: usize = 8;

/// The file's text, None when it does not exist; refused when its mode lets anyone but the owner read it.
///
/// The path is checked (a regular file, not a link) before it is opened, and the open file is checked to be the one
/// the path named. A writer replaces these files whole, by a rename ([`Store::write_json`]), so the name can move
/// to a newer file between the two: that is read again, up to [`MOVED_RETRIES`] times, rather than refused. Refused,
/// it was the gate's `admission=unpaired` for a paired key whose other dial had just touched `last_seen`.
pub fn read_private(path: &Path) -> Result<Option<String>, StoreError> {
    for _ in 0..MOVED_RETRIES {
        if let Some(read) = read_private_once(path)? {
            return Ok(read);
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into())
}

/// One try of [`read_private`]: None when the name moved to another file between the check and the open.
fn read_private_once(path: &Path) -> Result<Option<Option<String>>, StoreError> {
    use std::os::unix::fs::MetadataExt as _;
    let lmeta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Some(None)),
        Err(err) => return Err(err.into()),
    };
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    let file = match File::open(path) {
        Ok(file) => file,
        // Gone between the check and the open: the next try says whether it was removed or replaced.
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    if (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return Ok(None);
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(StoreError::Exposed(path.to_path_buf()));
    }
    if meta.len() > MAX_STORE_BYTES {
        return Err(StoreError::Corrupt("file"));
    }
    let mut text = String::new();
    file.take(MAX_STORE_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_STORE_BYTES {
        return Err(StoreError::Corrupt("file"));
    }
    Ok(Some(Some(text)))
}

pub(crate) use reach_core::hex::{hex, unhex};

fn unhex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
#[path = "pairing_tests.rs"]
pub(crate) mod tests;
