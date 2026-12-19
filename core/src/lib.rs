//! The reach contract: what every reach carrier, door and client shares, with no network code.
//!
//! Reach carries a client's session to a gateway across networks. This crate names the protocols a session may
//! carry and decides who may open them; how the bytes travel belongs to an adapter crate (QUIC over iroh, a browser
//! door, a tunnel a user brings).
//!
//! - [`alpn`]: every protocol's name, one ALPN per protocol and a new name for a protocol change.
//! - [`Proto`]: the bridged protocols a route opens a pipe for.
//! - [`roles`]: a paired key's [`roles::Role`] and its [`roles::Grants`], the load rule that fails a row closed, and
//!   what a delegation may cover.
//! - [`service_header`]: the service name a `quic` or `tcp` stream opens with.
//! - [`close`]: the application close codes an accept rule answers with.
//! - [`PeerId`]: the 32 bytes that name one paired key.
//! - [`pairing`]: a paired row as stored, its public read, and the words a refused pairing answers with.
//! - [`attest`]: what a row stores of its hardware attestation, and which rows need one.
//! - [`accept`]: the accept rule, one pure decision for every carrier and door.
//! - [`path`]: which path a session is on, the `reach_path` line that reports it, and [`OpenError`].
//! - [`wake`]: a wake request to a hosted push relay, and the bytes a gateway's key signs for it.
//! - [`wake_bind`]: a phone's registration with that relay: the code it proves its token with, and the gateways it
//!   lets wake it.
//! - [`hop`]: reach through a paired device: the packets a forwarder carries, the question it asks the gateway, and
//!   the gateway's answer.
//! - [`door`]: the door hello, how a client with no carrier key of its own proves a paired key to a door.
//! - [`passkey`]: a passkey as a paired key: what its row stores, the assertion a door takes as a proof, and its check.
//! - [`door_relay`]: the relay door: a device with a public address passes a browser's sealed packets to the home door.
//! - [`door_seats`]: the hellos a door waits on, by source address, so one sender's knocks crowd only itself.
//! - [`door_link`]: the link a browser is handed: where the door is, which certificates to pin, and an invitation.
//! - `session` (feature `session`): the [`Route`](session::Route), [`Session`](session::Session),
//!   [`Listener`](session::Listener) and [`Discovery`](session::Discovery) traits an adapter implements.
//!
//! Nothing here opens a socket, spawns a task or names a carrier's types, so a crate that only needs the words
//! (a config reader, a relay, a test) links nothing else.

pub mod accept;
pub mod alpn;
pub mod attest;
pub mod close;
pub mod door;
pub mod door_link;
pub mod door_relay;
pub mod door_rtc;
pub mod door_seats;
#[cfg(feature = "session")]
pub mod frame;
pub mod hex;
pub mod hop;
pub mod pairing;
pub mod passkey;
pub mod path;
mod peer;
// Kani proof harnesses, built only by `cargo kani`.
#[cfg(kani)]
mod proofs;
mod proto;
pub mod roles;
pub mod service;
#[cfg(feature = "session")]
pub mod session;
pub mod wake;
pub mod wake_bind;

pub use path::{OpenError, PathReport};
pub use peer::{tag_ok, PeerId, PeerIdError, TAG_BYTES};
pub use proto::Proto;
pub use service::{service_header, ServiceNameError, MAX_SERVICE_NAME};
