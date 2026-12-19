//! The accept rule: who may open which protocol, decided the same way on every carrier and door.
//!
//! A session is admitted by the paired row of the key it proved and by nothing else. The carrier proves the key and
//! names the protocol; this module decides. It reads no file and holds no connection: the caller looks the row up,
//! asks, and then closes or registers the session itself.

use crate::alpn::{DELEGATE_ALPN, FORWARDERS_ALPN, MCP_ALPN, PAIR_ALPN, PRESENCE_ALPN};
use crate::attest::{AttestMode, AttestPolicy, AttestRefusal};
use crate::close;
use crate::pairing::Paired;

/// What the accept rule decided for one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Admit,
    /// Not paired, and holding no delegation for this protocol.
    Unpaired,
    /// Paired, but the row does not grant this protocol.
    Role,
    /// Paired, but the row needs an attestation it lacks.
    Custody,
    /// Paired and attested, but by a key today's pins do not name. On the wire it closes as
    /// [`Admission::Custody`] does (the device re-pairs either way); the helper's log tells the two apart.
    Unpinned,
}

impl Admission {
    /// The close code and reason a refused session ends with; None when it is admitted.
    pub fn refusal(self) -> Option<(u32, &'static [u8])> {
        match self {
            Admission::Admit => None,
            Admission::Unpaired => Some((close::UNPAIRED, b"unpaired")),
            Admission::Role => Some((close::ROLE, b"role")),
            Admission::Custody | Admission::Unpinned => Some((close::CUSTODY, b"attest")),
        }
    }
}

/// True for the two protocols any key may open: pairing and delegation. Their handlers check a token or a signed
/// record themselves, so the accept rule does not apply to them.
pub fn open_to_any(alpn: &[u8]) -> bool {
    alpn == PAIR_ALPN || alpn == DELEGATE_ALPN
}

/// The accept rule for one session on `alpn` from a key whose paired row is `row` (None: not paired).
///
/// - A row that needs an attestation and has none is refused first, whatever it asks for.
/// - `vulpine/mcp/1` is delegated only: a paired key is refused it whatever its row says.
/// - Otherwise the row's grants decide; presence and the forwarders list are open to every paired row.
/// - A key with no row is admitted only when `delegated` says it holds a delegation for this session. `delegated` is
///   asked at most once, and only for a key with no row: answering it may spend a one-shot admission.
pub fn admit(
    row: Option<&Paired>,
    alpn: &[u8],
    mode: AttestMode,
    delegated: impl FnOnce() -> bool,
) -> Admission {
    match row {
        Some(row) if !row.admissible(mode) => Admission::Custody,
        Some(_) if alpn == MCP_ALPN => Admission::Role,
        Some(row)
            if row.grants.allows_alpn(alpn) || alpn == PRESENCE_ALPN || alpn == FORWARDERS_ALPN =>
        {
            Admission::Admit
        }
        Some(_) => Admission::Role,
        None if delegated() => Admission::Admit,
        None => Admission::Unpaired,
    }
}

/// [`admit`] under a whole attestation policy: a row attested by a key that today's pins do not name is
/// refused [`Admission::Unpinned`] before its grants are read; everything else is [`admit`]'s answer under the
/// policy's mode.
pub fn admit_under(
    row: Option<&Paired>,
    alpn: &[u8],
    policy: &AttestPolicy,
    delegated: impl FnOnce() -> bool,
) -> Admission {
    match row.map(|row| row.custody_under(policy)) {
        Some(Err(AttestRefusal::NotPinned)) => Admission::Unpinned,
        _ => admit(row, alpn, policy.mode, delegated),
    }
}
