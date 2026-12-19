//! Agent keys. An agent, an ACP
//! session, a herdr pane or a brain tool call gets its own throwaway iroh key for ONE connection, vouched for by a
//! paired `agent-signer` key, so a leaked agent key is worth one connection for minutes.
//!
//! - **The record** ([`Delegation`]) is fixed-layout bytes (little-endian, no JSON, so the signed bytes are
//!   unambiguous): `vulpine-delegate:1\0`, the signer's EndpointId, the ephemeral EndpointId, the audience (the
//!   gateway's EndpointId), the ALPN (one length byte, then the bytes), at most one service (one length byte, 0 for
//!   none, then the name), `issued_at` and `not_after` (u64 seconds), and a 16-byte random nonce. The signer's own iroh
//!   key signs those bytes (Ed25519); the domain separator keeps the signature from ever being a valid TLS or relay
//!   handshake signature. `not_after - issued_at` is [`DEFAULT_TTL_SECS`] by default and never over
//!   [`MAX_TTL_SECS`].
//! - **Presentation.** One QUIC connection has one ALPN and the accept rule runs before any stream, so the ephemeral
//!   key first opens `vulpine/delegate/1` (the one ALPN besides `vulpine/pair/1` an unpaired key may open), writes
//!   [`OP_PRESENT`] and the signed record on one stream, and the helper answers one line, `ok` or `no <reason>`
//!   ([`Refusal::word`]). It checks: the ephemeral key is the connection's remote key, the audience is this helper,
//!   the signature, the signer is a paired, admissible `agent-signer` row (no client or brain key ever
//!   signs a delegation) whose `may_delegate` covers the ALPN and service, the times (60 s skew), and the nonce unseen.
//!   It then records a one-shot admission: the same key's next connection on that ALPN is admitted by the accept rule
//!   and the admission is spent; its streams may name that one service only.
//! - **The replay store** ([`Ledger`]) keeps every nonce in memory until `not_after` + skew. A restart loses them, so a
//!   fresh helper refuses every delegation issued before its own start: a replay across a restart is refused without a
//!   file, and nothing secret is ever written.
//! - **Revocation through the signer.** Revoking the signer's row voids every unspent admission it vouched for and
//!   closes every live connection it delegated with `REVOKED`; the signer may also revoke one delegation by nonce
//!   ([`OP_REVOKE`]). Expiry closes nothing live by itself; a live delegated connection is closed with [`EXPIRED`]
//!   once it outlives its `not_after` by `[reach] delegate_max_live` (at most [`MAX_LIVE_SECS`]).
//! - **The client side:** [`delegate`] mints the key and the signed record for one connection; [`present`] hands it to
//!   the helper; the key is dropped with the connection.
//! - **Op 3, present on behalf:** the SIGNER presents the record from its
//!   own, already-allowed connection ([`present_for`]), so the ephemeral key touches neither the relay nor the helper
//!   before the helper knows it. The checks are op 1's with "the presenter is the record's signer" in place of "the
//!   presenter is the ephemeral key". A `vulpine/mcp/1` delegation must come this way ([`Refusal::Behalf`]), and op 3
//!   is where the MCP session caps are checked ([`Refusal::Limit`]): unspent admissions plus live leases per signer and
//!   on the helper; a delegation flagged [`FLAG_ROLLOVER`] moves a live session to a new key and needs a live lease of
//!   the signer's without a rollover already pending, instead of a free place.
//!
//! Nothing here logs a key, an EndpointId, a nonce or a signature: [`Delegation`]'s and [`Delegated`]'s `Debug` are
//! redacted, and a refusal is one closed word.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, VarInt, WeakConnectionHandle};
use iroh::{EndpointId, SecretKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{UnparsedPublicKey, ED25519};

use crate::{Proto, MAX_SERVICE_NAME};

/// The record's domain separator.
pub const DELEGATE_DOMAIN: &[u8] = b"vulpine-delegate:1\0";
/// A delegation's nonce length.
pub const NONCE_LEN: usize = 16;
/// An Ed25519 signature's length.
pub const SIGNATURE_LEN: usize = 64;
/// The default lifetime.
pub const DEFAULT_TTL_SECS: u64 = 300;
/// Unspent non-MCP delegations one signer may hold at once, below the table's global cap.
pub(crate) const PENDING_PER_SIGNER: usize = 256;
/// The longest lifetime a delegation may carry.
pub const MAX_TTL_SECS: u64 = 3600;
/// The most a live delegated connection may outlive its `not_after` (`[reach] delegate_max_live`).
pub const MAX_LIVE_SECS: u64 = 3600;
/// The clock skew allowed between the signer and the helper.
pub const SKEW_SECS: u64 = 60;
/// The longest ALPN a record may name.
pub const MAX_ALPN: usize = 32;
/// The close code for a live delegated connection that outlived `not_after` by `delegate_max_live`.
pub use reach_core::close::EXPIRED;
/// `vulpine/delegate/1`'s first byte: an ephemeral key presents its signed record.
pub const OP_PRESENT: u8 = 1;
/// `vulpine/delegate/1`'s first byte: a signer revokes one of its delegations by nonce.
pub const OP_REVOKE: u8 = 2;
/// `vulpine/delegate/1`'s first byte: a SIGNER presents a delegation on behalf of an
/// ephemeral key that has not yet touched the relay; a flags byte follows ([`FLAG_ROLLOVER`]), then the signed record.
pub const OP_PRESENT_FOR: u8 = 3;
/// Op 3's flags: this delegation rolls a live `vulpine/mcp/1` session over to a new key (its hello carries `resume`).
pub const FLAG_ROLLOVER: u8 = 1;
/// The most bytes one `vulpine/delegate/1` stream may carry (op 3's flags byte included).
pub const MAX_MESSAGE: usize = 2
    + DELEGATE_DOMAIN.len()
    + 96
    + 1
    + MAX_ALPN
    + 1
    + MAX_SERVICE_NAME
    + 16
    + NONCE_LEN
    + SIGNATURE_LEN;
/// How long a presentation may take before the helper drops it.
pub const PRESENT_TIMEOUT: Duration = Duration::from_secs(10);

/// The protocols a delegation may open (the client protocols the helper serves; ACP joins later).
fn delegable(alpn: &[u8]) -> Option<Proto> {
    Proto::ALL.into_iter().find(|p| p.alpn() == alpn)
}

/// One delegation: what the signer vouches for (the signed bytes are [`Delegation::to_bytes`]).
#[derive(Clone, PartialEq, Eq)]
pub struct Delegation {
    pub signer: EndpointId,
    pub ephemeral: EndpointId,
    pub audience: EndpointId,
    pub alpn: Vec<u8>,
    pub service: Option<String>,
    pub issued_at: u64,
    pub not_after: u64,
    pub nonce: [u8; NONCE_LEN],
}

impl fmt::Debug for Delegation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delegation")
            .field("alpn", &String::from_utf8_lossy(&self.alpn))
            .field("service", &self.service)
            .field("issued_at", &self.issued_at)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = bytes.split_at_checked(n)?;
    *bytes = rest;
    Some(head)
}

fn take_id(bytes: &mut &[u8]) -> Option<EndpointId> {
    let raw: [u8; 32] = take(bytes, 32)?.try_into().ok()?;
    EndpointId::from_bytes(&raw).ok()
}

fn take_u64(bytes: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(take(bytes, 8)?.try_into().ok()?))
}

impl Delegation {
    /// The signed bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let service = self.service.as_deref().unwrap_or("").as_bytes();
        let mut out = Vec::with_capacity(MAX_MESSAGE);
        out.extend_from_slice(DELEGATE_DOMAIN);
        out.extend_from_slice(self.signer.as_bytes());
        out.extend_from_slice(self.ephemeral.as_bytes());
        out.extend_from_slice(self.audience.as_bytes());
        out.push(self.alpn.len() as u8);
        out.extend_from_slice(&self.alpn);
        out.push(service.len() as u8);
        out.extend_from_slice(service);
        out.extend_from_slice(&self.issued_at.to_le_bytes());
        out.extend_from_slice(&self.not_after.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Parse a record from the front of `bytes`; returns it and the bytes after it. None for anything malformed.
    fn parse(mut bytes: &[u8]) -> Option<(Delegation, &[u8])> {
        if take(&mut bytes, DELEGATE_DOMAIN.len())? != DELEGATE_DOMAIN {
            return None;
        }
        let signer = take_id(&mut bytes)?;
        let ephemeral = take_id(&mut bytes)?;
        let audience = take_id(&mut bytes)?;
        let alpn_len = usize::from(*take(&mut bytes, 1)?.first()?);
        if alpn_len == 0 || alpn_len > MAX_ALPN {
            return None;
        }
        let alpn = take(&mut bytes, alpn_len)?.to_vec();
        let service_len = usize::from(*take(&mut bytes, 1)?.first()?);
        let service = match service_len {
            0 => None,
            n if n <= MAX_SERVICE_NAME => {
                let name = std::str::from_utf8(take(&mut bytes, n)?).ok()?;
                crate::service_header(name).ok()?;
                Some(name.to_string())
            }
            _ => return None,
        };
        let issued_at = take_u64(&mut bytes)?;
        let not_after = take_u64(&mut bytes)?;
        let nonce = take(&mut bytes, NONCE_LEN)?.try_into().ok()?;
        let record = Delegation {
            signer,
            ephemeral,
            audience,
            alpn,
            service,
            issued_at,
            not_after,
            nonce,
        };
        Some((record, bytes))
    }
}

/// A record and the signer's signature over its bytes: what rides `vulpine/delegate/1` after [`OP_PRESENT`].
#[derive(Clone, PartialEq, Eq)]
pub struct SignedDelegation {
    pub record: Delegation,
    pub signature: [u8; SIGNATURE_LEN],
}

impl fmt::Debug for SignedDelegation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedDelegation")
            .field("record", &self.record)
            .finish_non_exhaustive()
    }
}

impl SignedDelegation {
    /// `signer` signs `record` (the signer field must be `signer`'s own key).
    pub fn sign(signer: &SecretKey, record: Delegation) -> SignedDelegation {
        let signature = signer.sign(&record.to_bytes()).to_bytes();
        SignedDelegation { record, signature }
    }

    /// The record's bytes, then the signature.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.record.to_bytes();
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parse [`SignedDelegation::encode`]'s bytes, all of them; None for anything else.
    pub fn decode(bytes: &[u8]) -> Option<SignedDelegation> {
        let (record, rest) = Delegation::parse(bytes)?;
        let signature: [u8; SIGNATURE_LEN] = rest.try_into().ok()?;
        Some(SignedDelegation { record, signature })
    }

    /// True when the signature verifies under the record's signer key.
    pub fn verifies(&self) -> bool {
        UnparsedPublicKey::new(&ED25519, self.record.signer.as_bytes())
            .verify(&self.record.to_bytes(), &self.signature)
            .is_ok()
    }
}

/// Why a delegation was refused: one closed word each, never a key or a nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Delegations are not served (`[reach] delegations = false`).
    Off,
    /// Not one well-formed record and signature.
    Malformed,
    /// The signature does not verify under the record's signer key.
    Signature,
    /// The record's ephemeral key is not the key that presented it.
    Key,
    /// The record names another gateway.
    Audience,
    /// The signer is not a paired, admissible `agent-signer` row.
    Signer,
    /// The signer's `may_delegate` does not cover the ALPN and service, or the protocol cannot be delegated.
    Grant,
    /// `not_after - issued_at` is zero or over [`MAX_TTL_SECS`].
    Lifetime,
    /// Issued in the future (beyond the skew).
    Early,
    /// Past `not_after` (beyond the skew).
    Expired,
    /// Issued before this helper started: a replay across a restart cannot be told from a fresh one.
    Restarted,
    /// The nonce, or the ephemeral key, was seen before.
    Replayed,
    /// A revoke for a nonce this signer has no outstanding delegation under.
    Unknown,
    /// An MCP delegation presented by its ephemeral key (op 1); its signer presents it (op 3).
    Behalf,
    /// The signer's (or the helper's) MCP session cap is met, or a rollover with no session to roll.
    Limit,
}

impl Refusal {
    pub const ALL: [Refusal; 15] = [
        Refusal::Off,
        Refusal::Malformed,
        Refusal::Signature,
        Refusal::Key,
        Refusal::Audience,
        Refusal::Signer,
        Refusal::Grant,
        Refusal::Lifetime,
        Refusal::Early,
        Refusal::Expired,
        Refusal::Restarted,
        Refusal::Replayed,
        Refusal::Unknown,
        Refusal::Behalf,
        Refusal::Limit,
    ];

    pub fn word(self) -> &'static str {
        match self {
            Refusal::Off => "off",
            Refusal::Malformed => "malformed",
            Refusal::Signature => "signature",
            Refusal::Key => "key",
            Refusal::Audience => "audience",
            Refusal::Signer => "signer",
            Refusal::Grant => "grant",
            Refusal::Lifetime => "lifetime",
            Refusal::Early => "early",
            Refusal::Expired => "expired",
            Refusal::Restarted => "restarted",
            Refusal::Replayed => "replayed",
            Refusal::Unknown => "unknown",
            Refusal::Behalf => "behalf",
            Refusal::Limit => "limit",
        }
    }

    pub fn from_word(word: &str) -> Option<Refusal> {
        Refusal::ALL.into_iter().find(|r| r.word() == word)
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the gateway refused the delegation: {}", self.word())
    }
}

impl std::error::Error for Refusal {}

/// A freshly minted agent key and the signer's delegation for it. `Debug` is redacted.
pub struct Delegated {
    pub key: SecretKey,
    pub signed: SignedDelegation,
}

impl fmt::Debug for Delegated {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Delegated")
            .field("record", &self.signed.record)
            .finish_non_exhaustive()
    }
}

/// What a delegation opens: a client protocol and, for `vulpine/quic/1` and `vulpine/tcp/1`, its one service. Parsed
/// from the CLI's `--service` word: `ws`, `relay`, `quic:<name>` or `tcp:<name>`.
pub fn parse_target(word: &str) -> Result<(Proto, Option<String>), String> {
    const USE: &str = "a delegation opens ws, relay, quic:SERVICE or tcp:SERVICE";
    match word.split_once(':') {
        None => match word {
            "ws" => Ok((Proto::Ws, None)),
            "relay" => Ok((Proto::Relay, None)),
            _ => Err(USE.to_string()),
        },
        Some((proto, name)) => {
            let proto = match proto {
                "quic" => Proto::Quic,
                "tcp" => Proto::Tcp,
                _ => return Err(USE.to_string()),
            };
            crate::service_header(name).map_err(|err| err.detail)?;
            Ok((proto, Some(name.to_string())))
        }
    }
}

/// [`delegate_at`] now.
pub fn delegate(
    signer: &SecretKey,
    audience: EndpointId,
    proto: Proto,
    service: Option<&str>,
    ttl_secs: u64,
) -> Result<Delegated, String> {
    delegate_at(
        signer,
        audience,
        proto,
        service,
        ttl_secs,
        crate::pairing::now_secs(),
    )
}

/// Mint a fresh agent key and `signer`'s delegation for one connection to `audience` on `proto` (and `service`, which
/// `vulpine/quic/1` and `vulpine/tcp/1` need and the others refuse), issued at `now`, live `ttl_secs` (1 to
/// [`MAX_TTL_SECS`]).
pub fn delegate_at(
    signer: &SecretKey,
    audience: EndpointId,
    proto: Proto,
    service: Option<&str>,
    ttl_secs: u64,
    now: u64,
) -> Result<Delegated, String> {
    let named = matches!(proto, Proto::Quic | Proto::Tcp);
    match service {
        Some(name) if named => {
            crate::service_header(name).map_err(|err| err.detail)?;
        }
        None if !named => {}
        _ => return Err("quic and tcp delegations name one service; ws and relay none".into()),
    }
    mint(signer, audience, proto.alpn(), service, ttl_secs, now)
}

/// Mint a fresh agent key and `signer`'s delegation for one `vulpine/mcp/1` session to
/// `audience`, the session's `kind` word ([`crate::mcp::KINDS`]) as the service, issued at `now`, live `ttl_secs`.
pub fn delegate_mcp_at(
    signer: &SecretKey,
    audience: EndpointId,
    kind: &str,
    ttl_secs: u64,
    now: u64,
) -> Result<Delegated, String> {
    if !crate::mcp::kind_ok(kind) {
        return Err(crate::mcp::KIND_USE.to_string());
    }
    mint(
        signer,
        audience,
        crate::roles::MCP_ALPN,
        Some(kind),
        ttl_secs,
        now,
    )
}

fn mint(
    signer: &SecretKey,
    audience: EndpointId,
    alpn: &[u8],
    service: Option<&str>,
    ttl_secs: u64,
    now: u64,
) -> Result<Delegated, String> {
    if ttl_secs == 0 || ttl_secs > MAX_TTL_SECS {
        return Err(format!(
            "a delegation lives 1 to {MAX_TTL_SECS} seconds ({DEFAULT_TTL_SECS} by default)"
        ));
    }
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| "no randomness for the nonce".to_string())?;
    let key = SecretKey::generate();
    let record = Delegation {
        signer: signer.public(),
        ephemeral: key.public(),
        audience,
        alpn: alpn.to_vec(),
        service: service.map(str::to_string),
        issued_at: now,
        not_after: now.saturating_add(ttl_secs),
        nonce,
    };
    let signed = SignedDelegation::sign(signer, record);
    Ok(Delegated { key, signed })
}

/// One spendable or live delegation, as the helper holds it.
#[derive(Debug, Clone)]
pub(crate) struct Grant {
    pub signer: EndpointId,
    pub alpn: Vec<u8>,
    pub service: Option<String>,
    pub not_after: u64,
    pub nonce: [u8; NONCE_LEN],
    /// Presented with op 3's rollover flag (an MCP session moving to this key; not held to the cap).
    pub rollover: bool,
}

/// How a delegation was presented: by its ephemeral key (op 1) or by its signer (op 3, maybe a rollover).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Presented {
    pub behalf: bool,
    pub rollover: bool,
}

/// What the MCP handler learns of a live delegated `vulpine/mcp/1` connection.
#[derive(Debug, Clone)]
pub(crate) struct McpLive {
    pub signer: EndpointId,
    pub kind: String,
    pub rollover: bool,
    /// When the live cap closes this connection `EXPIRED` (`not_after` + `delegate_max_live`).
    pub live_until: u64,
}

struct Live {
    grant: Grant,
    handles: Vec<WeakConnectionHandle>,
    /// This connection carries one MCP session's lease (counted against the caps until it closes or rolls on).
    counted: bool,
}

#[derive(Default)]
struct Tables {
    /// Every nonce seen, kept until its `not_after` + skew.
    seen: HashMap<[u8; NONCE_LEN], u64>,
    /// One-shot admissions not yet spent, by ephemeral key.
    pending: HashMap<EndpointId, Grant>,
    /// Spent admissions with their connection, by ephemeral key.
    live: HashMap<EndpointId, Live>,
    /// The MCP session caps (per signer, on the helper) checked at op 3; None while MCP is not served.
    mcp_caps: Option<(usize, usize)>,
}

impl Tables {
    fn prune(&mut self, now: u64) {
        self.seen.retain(|_, forget_at| *forget_at >= now);
        self.pending
            .retain(|_, grant| grant.not_after.saturating_add(SKEW_SECS) >= now);
        self.live.retain(|_, live| {
            live.handles
                .retain(|h| h.upgrade().is_some_and(|c| c.close_reason().is_none()));
            !live.handles.is_empty()
        });
    }

    /// Room for one more MCP admission from `signer`. A fresh session counts its unspent admissions
    /// and its live leases against the caps; a rollover needs a live lease of the signer's without a rollover pending.
    fn mcp_room(&self, signer: EndpointId, rollover: bool) -> Result<(), Refusal> {
        let Some((per_signer, total)) = self.mcp_caps else {
            return Ok(());
        };
        let mcp = |alpn: &[u8]| alpn == crate::roles::MCP_ALPN;
        let (mut mine, mut all, mut leases, mut rolls) = (0, 0, 0, 0);
        for grant in self.pending.values().filter(|g| mcp(&g.alpn)) {
            let own = grant.signer == signer;
            match grant.rollover {
                true => rolls += usize::from(own),
                false => {
                    all += 1;
                    mine += usize::from(own);
                }
            }
        }
        for live in self.live.values().filter(|l| l.counted) {
            all += 1;
            if live.grant.signer == signer {
                mine += 1;
                leases += 1;
            }
        }
        let room = if rollover {
            rolls < leases
        } else {
            mine < per_signer && all < total
        };
        room.then_some(()).ok_or(Refusal::Limit)
    }
}

/// The helper's delegation state: the replay store, the one-shot admissions and the live delegated connections.
/// In memory only; a restart starts empty and refuses every delegation issued before it ([`Refusal::Restarted`]).
pub struct Ledger {
    started_at: u64,
    max_live: Duration,
    tables: Mutex<Tables>,
}

impl fmt::Debug for Ledger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ledger")
            .field("started_at", &self.started_at)
            .finish_non_exhaustive()
    }
}

impl Ledger {
    pub fn new(started_at: u64, max_live: Duration) -> Ledger {
        Ledger {
            started_at,
            max_live,
            tables: Mutex::new(Tables::default()),
        }
    }

    fn tables(&self) -> MutexGuard<'_, Tables> {
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Check a presented delegation and record its one-shot admission. `remote` presented it, `audience` is this
    /// helper; `signer_allows` answers for the record's signer row ([`Refusal::Signer`]: not a paired, admissible
    /// `agent-signer`; [`Refusal::Grant`]: its `may_delegate` does not cover the record) and runs under the same lock as [`Ledger::void_signer`], so an admission is either
    /// recorded before a revoke voids it or refused after. Op 1 only; the helper calls [`Ledger::accept_with`].
    #[cfg(test)]
    pub(crate) fn accept(
        &self,
        signed: &SignedDelegation,
        remote: EndpointId,
        audience: EndpointId,
        now: u64,
        signer_allows: impl FnOnce(&Delegation) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        self.accept_with(
            signed,
            remote,
            audience,
            now,
            Presented::default(),
            signer_allows,
        )
    }

    /// [`Ledger::accept`] for either op. Op 3 (`how.behalf`): `remote` must be the record's signer instead of its
    /// ephemeral key. An MCP delegation must come by op 3 ([`Refusal::Behalf`]) and fit the caps ([`Refusal::Limit`]).
    pub(crate) fn accept_with(
        &self,
        signed: &SignedDelegation,
        remote: EndpointId,
        audience: EndpointId,
        now: u64,
        how: Presented,
        signer_allows: impl FnOnce(&Delegation) -> Result<(), Refusal>,
    ) -> Result<(), Refusal> {
        let record = &signed.record;
        let presenter = if how.behalf {
            record.signer
        } else {
            record.ephemeral
        };
        if presenter != remote {
            return Err(Refusal::Key);
        }
        if record.audience != audience {
            return Err(Refusal::Audience);
        }
        if !signed.verifies() {
            return Err(Refusal::Signature);
        }
        let lifetime = record.not_after.saturating_sub(record.issued_at);
        if record.not_after <= record.issued_at || lifetime > MAX_TTL_SECS {
            return Err(Refusal::Lifetime);
        }
        if record.issued_at > now.saturating_add(SKEW_SECS) {
            return Err(Refusal::Early);
        }
        if record.not_after.saturating_add(SKEW_SECS) < now {
            return Err(Refusal::Expired);
        }
        if record.issued_at < self.started_at {
            return Err(Refusal::Restarted);
        }
        // An MCP delegation names one kind word as its service.
        let shape_ok = match delegable(&record.alpn) {
            Some(Proto::Quic | Proto::Tcp) => record.service.is_some(),
            Some(_) => record.service.is_none(),
            None if record.alpn == crate::roles::MCP_ALPN => {
                record.service.as_deref().is_some_and(crate::mcp::kind_ok)
            }
            None => false,
        };
        if !shape_ok {
            return Err(Refusal::Grant);
        }
        let mcp = record.alpn == crate::roles::MCP_ALPN;
        if mcp && !how.behalf {
            return Err(Refusal::Behalf);
        }
        if how.rollover && !mcp {
            return Err(Refusal::Malformed);
        }
        let ephemeral = record.ephemeral;
        let mut tables = self.tables();
        tables.prune(now);
        if tables.seen.contains_key(&record.nonce)
            || tables.pending.contains_key(&ephemeral)
            || tables.live.contains_key(&ephemeral)
        {
            return Err(Refusal::Replayed);
        }
        const MAX_PENDING_DELEGATIONS: usize = 4096;
        const MAX_SEEN_NONCES: usize = 65_536;
        if tables.pending.len() >= MAX_PENDING_DELEGATIONS || tables.seen.len() >= MAX_SEEN_NONCES {
            return Err(Refusal::Limit);
        }
        // The signer is checked after the replay check, under the lock revoke voids under.
        signer_allows(record)?;
        // One paired signer cannot fill the table for the rest (MCP has its own caps in `mcp_room`).
        if !mcp
            && tables
                .pending
                .values()
                .filter(|g| g.signer == record.signer && g.alpn != crate::roles::MCP_ALPN)
                .count()
                >= PENDING_PER_SIGNER
        {
            return Err(Refusal::Limit);
        }
        if mcp {
            tables.mcp_room(record.signer, how.rollover)?;
        }
        tables
            .seen
            .insert(record.nonce, record.not_after.saturating_add(SKEW_SECS));
        tables.pending.insert(
            ephemeral,
            Grant {
                signer: record.signer,
                alpn: record.alpn.clone(),
                service: record.service.clone(),
                not_after: record.not_after,
                nonce: record.nonce,
                rollover: how.rollover,
            },
        );
        Ok(())
    }

    /// The accept rule's delegated path: spend `remote`'s one-shot admission for `conn`'s ALPN, while unexpired and
    /// while `signer_ok` still holds for its signer, and register the connection as live (all under one lock).
    /// Returns the grant, or None (the caller closes the connection as unpaired). A spent admission is gone whatever
    /// the outcome. Arms the live cap (`not_after` + `delegate_max_live`).
    pub(crate) fn admit(
        &self,
        conn: &Connection,
        now: u64,
        signer_ok: impl FnOnce(EndpointId) -> bool,
    ) -> Option<Grant> {
        let remote = conn.remote_id();
        let mut tables = self.tables();
        tables.prune(now);
        let grant = tables.pending.remove(&remote)?;
        if grant.alpn != conn.alpn()
            || grant.not_after.saturating_add(SKEW_SECS) < now
            || !signer_ok(grant.signer)
        {
            return None;
        }
        let handle = conn.weak_handle();
        let counted = grant.alpn == crate::roles::MCP_ALPN && !grant.rollover;
        tables.live.insert(
            remote,
            Live {
                grant: grant.clone(),
                handles: vec![handle.clone()],
                counted,
            },
        );
        drop(tables);
        let until = grant
            .not_after
            .saturating_add(self.max_live.as_secs())
            .saturating_sub(now);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(until)).await;
            if let Some(conn) = handle.upgrade() {
                conn.close(VarInt::from_u32(EXPIRED), b"expired");
            }
        });
        Some(grant)
    }

    /// Who `remote`'s live delegated `vulpine/mcp/1` connection speaks for, if any.
    pub(crate) fn live_mcp(&self, remote: EndpointId) -> Option<McpLive> {
        let tables = self.tables();
        let live = tables.live.get(&remote)?;
        (live.grant.alpn == crate::roles::MCP_ALPN).then_some(())?;
        Some(McpLive {
            signer: live.grant.signer,
            kind: live.grant.service.clone()?,
            rollover: live.grant.rollover,
            live_until: live.grant.not_after.saturating_add(self.max_live.as_secs()),
        })
    }

    /// The MCP session caps op 3 checks (`mcp_machine_sessions`, `mcp_sessions`).
    pub(crate) fn set_mcp_caps(&self, per_signer: usize, total: usize) {
        self.tables().mcp_caps = Some((per_signer, total));
    }

    /// A lease rolled from `from`'s connection to `to`'s: the caps count it on `to` from now on.
    pub(crate) fn move_lease(&self, from: EndpointId, to: EndpointId) {
        let mut tables = self.tables();
        if let Some(old) = tables.live.get_mut(&from) {
            old.counted = false;
        }
        if let Some(new) = tables.live.get_mut(&to) {
            new.counted = true;
        }
    }

    /// True when `remote` holds a live delegated connection on `alpn` for exactly `service` (the stream header's check).
    pub(crate) fn allows_service(&self, remote: EndpointId, alpn: &[u8], service: &str) -> bool {
        self.tables().live.get(&remote).is_some_and(|live| {
            live.grant.alpn == alpn && live.grant.service.as_deref() == Some(service)
        })
    }

    /// Void everything `signer` vouched for: unspent admissions are dropped and the live connections' handles are
    /// returned for the caller to close.
    pub(crate) fn void_signer(&self, signer: EndpointId) -> Vec<WeakConnectionHandle> {
        let mut tables = self.tables();
        tables.pending.retain(|_, grant| grant.signer != signer);
        let gone: Vec<EndpointId> = tables
            .live
            .iter()
            .filter(|(_, live)| live.grant.signer == signer)
            .map(|(id, _)| *id)
            .collect();
        gone.into_iter()
            .filter_map(|id| tables.live.remove(&id))
            .flat_map(|live| live.handles)
            .collect()
    }

    /// Void one delegation by its nonce, only for its own signer. Returns the live handles to close, or None when the
    /// signer has no outstanding delegation under that nonce.
    pub(crate) fn void_nonce(
        &self,
        signer: EndpointId,
        nonce: &[u8; NONCE_LEN],
    ) -> Option<Vec<WeakConnectionHandle>> {
        let mut tables = self.tables();
        let matches = |grant: &Grant| grant.signer == signer && &grant.nonce == nonce;
        let pending = tables
            .pending
            .iter()
            .find(|(_, grant)| matches(grant))
            .map(|(id, _)| *id);
        if let Some(id) = pending {
            tables.pending.remove(&id);
            return Some(Vec::new());
        }
        let live = tables
            .live
            .iter()
            .find(|(_, live)| matches(&live.grant))
            .map(|(id, _)| *id)?;
        tables.live.remove(&live).map(|live| live.handles)
    }

    /// The signers with anything outstanding (unspent and unexpired, or live).
    pub(crate) fn signers(&self, now: u64) -> Vec<EndpointId> {
        let mut out: Vec<EndpointId> = self.counts(now).into_keys().collect();
        out.sort();
        out
    }

    /// Per signer: its unspent, unexpired admissions plus its live delegated connections.
    pub fn counts(&self, now: u64) -> HashMap<EndpointId, usize> {
        let mut tables = self.tables();
        tables.prune(now);
        let mut out = HashMap::new();
        for grant in tables.pending.values() {
            *out.entry(grant.signer).or_default() += 1;
        }
        for live in tables.live.values() {
            *out.entry(live.grant.signer).or_default() += 1;
        }
        out
    }
}

#[path = "delegate_wire.rs"]
mod wire;
pub use wire::{present, present_for, revoke_one, DelegateHandler, PresentError};

#[cfg(test)]
#[path = "delegate_tests.rs"]
mod tests;
