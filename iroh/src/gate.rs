//! The helper's accept rule: [`Gate`], an iroh [`EndpointHooks`]
//! whose `after_handshake` runs once the TLS handshake has proved the remote's key and before the connection reaches
//! any protocol handler. The decision itself is the contract crate's (`reach_core::accept`); this type keeps what a
//! decision needs on this carrier: the live-connection table a revoke closes, the delegation ledger, and the
//! hop carrier whose carried connections it checks. [`crate::helper`] describes each rule and re-exports the type.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, Side, VarInt, WeakConnectionHandle,
};
use iroh::EndpointId;
use reach_core::accept::Admission;
use reach_core::close::REVOKED;

use crate::attest::AttestPolicy;
use crate::delegate::{Ledger, SignedDelegation, MAX_LIVE_SECS, NONCE_LEN};
use crate::pairing::{now_secs, Role, Store, StoreError};
use crate::roles::DELEGATE_ALPN;
use crate::{Proto, ServiceCheck};

/// The accept rule and the live-connection table. Cloning shares one table.
#[derive(Clone)]
pub struct Gate {
    inner: Arc<GateInner>,
}

struct GateInner {
    store: Store,
    policy: AttestPolicy,
    /// Live accepted connections per key, as weak handles.
    live: Mutex<HashMap<EndpointId, Vec<WeakConnectionHandle>>>,
    /// Delegations (the replay store, one-shot admissions, live delegated connections), in memory only.
    ledger: Ledger,
    /// Run after every revoke and refresh ([`Gate::on_change`]).
    changed: Mutex<Vec<Changed>>,
    /// The helper's hop carrier, when it serves `vulpine/hop/1`.
    hop: std::sync::OnceLock<crate::hop::HopCarrier>,
}

/// What a door registers to hear that the paired list changed.
pub type Changed = Arc<dyn Fn() + Send + Sync>;

impl fmt::Debug for Gate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gate").finish_non_exhaustive()
    }
}

impl Gate {
    /// The gate under `attest = "sensitive"` (the default).
    pub fn new(store: Store) -> Self {
        Self::with_policy(store, AttestPolicy::sensitive())
    }

    pub fn with_policy(store: Store, policy: AttestPolicy) -> Self {
        Self::with_delegation(store, policy, Duration::from_secs(MAX_LIVE_SECS))
    }

    /// The gate with `max_live` (`[reach] delegate_max_live`) capping how long a delegated connection may outlive
    /// its delegation. The ledger starts now: a delegation issued before this moment is refused.
    pub fn with_delegation(store: Store, policy: AttestPolicy, max_live: Duration) -> Self {
        Self {
            inner: Arc::new(GateInner {
                store,
                policy,
                live: Mutex::new(HashMap::new()),
                ledger: Ledger::new(now_secs(), max_live),
                changed: Mutex::new(Vec::new()),
                hop: std::sync::OnceLock::new(),
            }),
        }
    }

    /// The carrier whose carried connections this gate checks. Set once, before the endpoint serves.
    pub(crate) fn set_hop(&self, carrier: crate::hop::HopCarrier) {
        let _already = self.inner.hop.set(carrier);
    }

    pub fn store(&self) -> &Store {
        &self.inner.store
    }

    /// The attestation policy every admit holds a row to (the door's accept rule, the forwarder's hop answers); a
    /// door the helper binary serves asks it too.
    pub fn policy(&self) -> &AttestPolicy {
        &self.inner.policy
    }

    /// Run `hook` after every [`Gate::revoke`] and [`Gate::refresh`]. This gate closes the iroh
    /// connections of a key that left the list; a door closes its own sessions of that key from here.
    pub fn on_change(&self, hook: Changed) {
        self.inner
            .changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    fn changed(&self) {
        let hooks = self
            .inner
            .changed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hook in hooks {
            hook();
        }
    }

    /// How many live connections the gate is tracking (closed ones pruned).
    pub fn live_count(&self) -> usize {
        let mut live = self.live();
        prune(&mut live);
        live.values().map(Vec::len).sum()
    }

    /// Revoke `label`: remove its key from the paired list, then close its live connections at once. Returns how
    /// many connections were closed, or None when the label was not paired.
    pub fn revoke(&self, label: &str) -> Result<Option<usize>, StoreError> {
        let Some(peer) = self.inner.store.revoke(label)? else {
            return Ok(None);
        };
        // A passkey row's key is no carrier key, so it holds no connection here; its door sessions
        // are closed from `changed`, as every row's are.
        let closed = match crate::session::endpoint_id(&peer) {
            Some(id) => {
                let handles = self.live().remove(&id).unwrap_or_default();
                // A revoked signer's delegations are void, and the connections they admitted close with it.
                let delegated = self.inner.ledger.void_signer(id);
                close_all(handles, REVOKED) + close_all(delegated, REVOKED)
            }
            None => 0,
        };
        self.changed();
        Ok(Some(closed))
    }

    /// Close every live connection whose key is no longer paired (after another process changed the paired list).
    /// Returns how many were closed.
    pub fn refresh(&self) -> Result<usize, StoreError> {
        let mut live = self.live();
        let paired: Vec<String> = self
            .inner
            .store
            .paired()?
            .into_iter()
            .map(|p| p.endpoint_id)
            .collect();
        let gone: Vec<EndpointId> = live
            .keys()
            .filter(|id| !paired.contains(&id.to_string()))
            .copied()
            .collect();
        let mut closed = 0;
        for id in gone {
            closed += close_all(live.remove(&id).unwrap_or_default(), REVOKED);
        }
        drop(live);
        // A signer no longer a paired, admissible agent-signer row voids what it vouched for.
        for signer in self.inner.ledger.signers(now_secs()) {
            if !self.signer_row_ok(signer) {
                closed += close_all(self.inner.ledger.void_signer(signer), REVOKED);
            }
        }
        self.changed();
        Ok(closed)
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashMap<EndpointId, Vec<WeakConnectionHandle>>> {
        self.inner
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The accept rule for one connection: the key and the ALPN together. `vulpine/pair/1` and
    /// `vulpine/delegate/1` are open to any key: their handlers check a token or a delegation; each is served only
    /// when the router lists it.
    fn admit(&self, conn: &Connection) -> Admission {
        if conn.side() != Side::Server || reach_core::accept::open_to_any(conn.alpn()) {
            return Admission::Admit;
        }
        let remote = conn.remote_id();
        let admission = {
            // The paired check and the registration share the lock revoke closes under (see the module doc).
            let mut live = self.live();
            // A store that cannot be read: closed (fail closed), and the ledger is never asked.
            let Ok(row) = self.inner.store.row_of(remote) else {
                return Admission::Unpaired;
            };
            // The decision is the contract crate's; this gate keeps the handles and the ledger.
            // Under the whole policy, so a row attested by a key no longer pinned is refused.
            let admission = reach_core::accept::admit_under(
                row.as_ref(),
                conn.alpn(),
                &self.inner.policy,
                // Not paired, but holding a one-shot admission for this ALPN from a signer still allowed.
                || {
                    self.inner
                        .ledger
                        .admit(conn, now_secs(), |signer| self.signer_row_ok(signer))
                        .is_some()
                },
            );
            match (&row, admission) {
                (Some(_), Admission::Admit) => {
                    prune(&mut live);
                    live.entry(remote).or_default().push(conn.weak_handle());
                }
                // A delegated key: the ledger holds its handle, and it has no row whose `last_seen` to touch.
                (None, Admission::Admit) => return Admission::Admit,
                _ => {}
            }
            admission
        };
        if admission == Admission::Admit {
            // last_seen is best effort: a failed write never refuses a paired key.
            let _touched = self.inner.store.touch(remote, now_secs());
        }
        admission
    }

    /// Who a live delegated `vulpine/mcp/1` connection from `remote` speaks for (with its rollover flag and
    /// live cap), and the signer row's label. None when `remote` holds no such connection or the signer left the list.
    pub(crate) fn mcp_session(
        &self,
        remote: EndpointId,
    ) -> Option<(crate::delegate::McpLive, String)> {
        let live = self.inner.ledger.live_mcp(remote)?;
        let row = self.inner.store.row_of(live.signer).ok()??;
        Some((live, row.label))
    }

    /// The MCP session caps op 3 checks; set when the helper serves `vulpine/mcp/1`.
    pub(crate) fn set_mcp_caps(&self, per_signer: usize, total: usize) {
        self.inner.ledger.set_mcp_caps(per_signer, total);
    }

    /// A lease rolled over from `from`'s connection to `to`'s (the caps follow it).
    pub(crate) fn move_mcp_lease(&self, from: EndpointId, to: EndpointId) {
        self.inner.ledger.move_lease(from, to);
    }

    /// True when `remote`'s row grants `service` inside `proto` (the stream header's check; fail closed). A key
    /// that is not paired may name only the one service its live delegation names.
    pub fn allows_service(&self, remote: EndpointId, proto: Proto, service: &str) -> bool {
        match self.inner.store.row_of(remote) {
            Ok(Some(row)) => {
                row.admissible_under(&self.inner.policy)
                    && row.grants.allows_service(proto, service)
            }
            Ok(None) => self
                .inner
                .ledger
                .allows_service(remote, proto.alpn(), service),
            Err(_) => false,
        }
    }

    /// True when `signer` is a paired, admissible `agent-signer` row that may open `vulpine/delegate/1` (no
    /// client or brain key signs a delegation).
    fn signer_row_ok(&self, signer: EndpointId) -> bool {
        matches!(
            self.inner.store.row_of(signer),
            Ok(Some(row)) if row.role == Role::AgentSigner
                && row.admissible_under(&self.inner.policy)
                && row.grants.allows_alpn(DELEGATE_ALPN)
        )
    }

    /// Check a delegation presented on `vulpine/delegate/1` by `remote` to this helper (`audience`) and record its
    /// one-shot admission. The signer's row must also cover the record's ALPN and service in `may_delegate`.
    pub(crate) fn present(
        &self,
        signed: &SignedDelegation,
        remote: EndpointId,
        audience: EndpointId,
        how: crate::delegate::Presented,
    ) -> Result<(), crate::delegate::Refusal> {
        self.inner
            .ledger
            .accept_with(signed, remote, audience, now_secs(), how, |record| {
                use crate::delegate::Refusal;
                if !self.signer_row_ok(record.signer) {
                    return Err(Refusal::Signer);
                }
                match self.inner.store.row_of(record.signer) {
                    Ok(Some(row))
                        if row
                            .grants
                            .may_delegate_covers(&record.alpn, record.service.as_deref()) =>
                    {
                        Ok(())
                    }
                    _ => Err(Refusal::Grant),
                }
            })
    }

    /// `remote` (a signer) revokes one of its own delegations by nonce; Some(closed live connections), or None
    /// when `remote` is not an allowed signer or has no outstanding delegation under that nonce.
    pub(crate) fn revoke_delegation(
        &self,
        remote: EndpointId,
        nonce: &[u8; NONCE_LEN],
    ) -> Option<usize> {
        if !self.signer_row_ok(remote) {
            return None;
        }
        let handles = self.inner.ledger.void_nonce(remote, nonce)?;
        Some(close_all(handles, REVOKED))
    }

    /// Per paired agent-signer label, its outstanding delegations (unspent and unexpired, or live). Labels and
    /// counts only (the Admin's Paired devices card).
    pub fn delegation_counts(&self) -> BTreeMap<String, usize> {
        let counts = self.inner.ledger.counts(now_secs());
        let Ok(rows) = self.inner.store.paired() else {
            return BTreeMap::new();
        };
        rows.into_iter()
            .filter(|row| row.role == Role::AgentSigner)
            .map(|row| {
                let n = row
                    .endpoint_id
                    .parse::<EndpointId>()
                    .ok()
                    .and_then(|id| counts.get(&id).copied())
                    .unwrap_or(0);
                (row.label, n)
            })
            .collect()
    }

    /// The one paired, admissible `brain` row's key the brain link dials (fail closed: none, or more than one).
    pub(crate) fn brain_target(&self) -> Result<EndpointId, crate::brain::LinkRefusal> {
        use crate::brain::LinkRefusal;
        let rows = self
            .inner
            .store
            .paired()
            .map_err(|_| LinkRefusal::NoBrain)?;
        let mut brains = rows
            .iter()
            .filter(|row| row.role == Role::Brain && row.admissible_under(&self.inner.policy));
        let brain = brains.next().ok_or(LinkRefusal::NoBrain)?;
        if brains.next().is_some() {
            return Err(LinkRefusal::ManyBrains);
        }
        brain.endpoint_id.parse().map_err(|_| LinkRefusal::NoBrain)
    }

    /// Register an outgoing brain connection under `brain`'s key, so revoke and refresh close it like an accepted
    /// one. False (and nothing registered) when `brain` is no longer an admissible `brain` row; the check and the
    /// registration share the lock revoke closes under.
    pub(crate) fn register_outbound(&self, brain: EndpointId, conn: &Connection) -> bool {
        let mut live = self.live();
        match self.inner.store.row_of(brain) {
            Ok(Some(row))
                if row.role == Role::Brain && row.admissible_under(&self.inner.policy) =>
            {
                prune(&mut live);
                live.entry(brain).or_default().push(conn.weak_handle());
                true
            }
            _ => false,
        }
    }

    /// The bridge's [`ServiceCheck`] for `proto`.
    pub(crate) fn service_check(&self, proto: Proto) -> ServiceCheck {
        let gate = self.clone();
        Arc::new(move |remote, service| gate.allows_service(remote, proto, service))
    }
}

fn prune(live: &mut HashMap<EndpointId, Vec<WeakConnectionHandle>>) {
    live.retain(|_, handles| {
        handles.retain(|h| h.upgrade().is_some_and(|c| c.close_reason().is_none()));
        !handles.is_empty()
    });
}

fn close_all(handles: Vec<WeakConnectionHandle>, code: u32) -> usize {
    let mut closed = 0;
    for conn in handles.iter().filter_map(WeakConnectionHandle::upgrade) {
        if conn.close_reason().is_none() {
            conn.close(VarInt::from_u32(code), b"revoked");
            closed += 1;
        }
    }
    closed
}

impl EndpointHooks for Gate {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        // A connection that came through a forwarder carries only the key that forwarder asked
        // about. It is refused before the paired list is read, with the word any refused stream gets.
        let carried_wrong = conn.side() == Side::Server
            && self.inner.hop.get().is_some_and(|hop| hop.refuses(conn));
        if carried_wrong {
            return AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(reach_core::close::REFUSED),
                reason: b"hop".to_vec(),
            };
        }
        let (began, admission) = (std::time::Instant::now(), self.admit(conn));
        crate::helper_log::gate(conn.alpn(), admission, began); // A refusal is one stamped line
        match admission.refusal() {
            None => AfterHandshakeOutcome::Accept,
            Some((code, reason)) => AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(code),
                reason: reason.to_vec(),
            },
        }
    }
}
