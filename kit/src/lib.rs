//! The reach conformance kit: the rules every carrier and door passes before it is registered.
//!
//! An adapter describes itself as a [`Carrier`]: how to get a paired client, an unpaired one, the sessions its
//! listener admitted, and how to revoke a key. [`check`] then runs the rules against it:
//!
//! | rule | what must hold |
//! |---|---|
//! | [`echo`] | a paired key's session carries a two-way stream, a one-way stream each way and, where the carrier has datagrams, a datagram both ways |
//! | [`unpaired`] | a key that is not paired is closed with `UNPAIRED`, and its session never reaches the protocol |
//! | [`role`] | a paired key asking for a protocol its row lacks is closed with `ROLE`, and never reaches the protocol |
//! | [`revoke`] | revoking a key closes its live session with `REVOKED`, and its next dial is refused |
//! | [`datagram_cap`] | a datagram over the carrier's cap is refused whole; a stream-only carrier says it has none |
//!
//! Along the way every refusal's words are checked to carry no key ([`Failure`] names the rule that broke).
//!
//! The kit names no runtime: it awaits the carrier's own futures, so an adapter runs it under the executor its
//! tests already use and puts its own deadline around [`check`].
//!
//! [`mem`] is an in-memory carrier that passes the kit, for protocol tests that need a session and no network.
//!
//! [`fault`] is the fault model: what a bad link does to each packet (loss, duplicates, reordering, delay, a rate
//! limit, outages), decided from one seed so a failure can be run again. A carrier applies it; the kit has no
//! timer. The fault rule (a voice turn under faults finishes or falls back to its stream, never hangs) is run by
//! the adapter that has voice, over a carrier that applies this model below its transport.

use std::fmt;

use reach_core::session::{BoxFuture, Ended, Route, Session};
use reach_core::PeerId;

pub mod fault;
pub mod mem;
mod rules;

pub use rules::{check, datagram_cap, echo, revoke, role, unpaired, GRANTED, UNGRANTED};

/// One client the carrier made: its key and a route to the carrier's listener.
pub struct Client {
    pub peer: PeerId,
    pub route: Box<dyn Route>,
}

/// What an adapter gives the kit: its carrier, with one listener behind the accept rule.
///
/// The listener must accept [`GRANTED`] and [`UNGRANTED`] as protocols. A paired client's row is a new client row's
/// default grants (`Grants::for_role(Role::Client)`), which grant the first and not the second.
pub trait Carrier: Send + Sync {
    /// The carrier's name, for a failure's words.
    fn name(&self) -> &'static str;
    /// A new client whose key is paired.
    fn paired_client(&self) -> BoxFuture<'_, Client>;
    /// A new client whose key is not paired.
    fn unpaired_client(&self) -> BoxFuture<'_, Client>;
    /// The next session the listener admitted, in the order they arrived.
    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>>;
    /// Revoke `peer`: its row leaves the paired list and its live sessions are closed.
    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()>;
    /// How many sessions the listener has handed to the protocol so far.
    fn admitted(&self) -> u64;
    /// Wait long enough that a session on its way to the protocol would have been counted by [`Carrier::admitted`].
    /// The kit also uses it as its clock: a session that must close is given forty of these before it fails the
    /// rule, so a carrier with real latency makes this a real wait (the iroh adapter: 250 ms).
    fn settle(&self) -> BoxFuture<'_, ()>;
}

/// A rule the carrier broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The rule's name: `echo`, `unpaired`, `role`, `revoke` or `datagram-cap`.
    pub rule: &'static str,
    pub carrier: &'static str,
    pub detail: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} fails the {} rule: {}",
            self.carrier, self.rule, self.detail
        )
    }
}

impl std::error::Error for Failure {}
