//! Reach's WebTransport door: the way in for a client that cannot open the carrier's own
//! QUIC, which today means a browser.
//!
//! - [`Door`] listens for WebTransport over HTTP/3 with a [`DoorCert`], runs the door hello
//!   ([`reach_core::door`]) on every arrival and hands each admitted session out through
//!   [`reach_core::session::Listener`]. Who is admitted is the caller's [`Admit`]: the door holds no paired list.
//! - [`DoorRoute`] is the native client: a [`reach_core::session::Route`] that pins the door's certificate by hash,
//!   as a browser does, and answers the hello with a key it is handed a signer for. Tests, the conformance kit and
//!   a native client use it; a browser uses the TypeScript client.
//!
//! Both ends give the protocol a [`reach_core::session::Session`]: streams and datagrams map one to one.
//!
//! What the transport proves and what the hello proves are different things. The certificate proves the door to
//! the client (by the hash the client pinned). It proves nothing about the client, so the door reads no protocol
//! byte until the hello has proved a key and [`Admit`] has admitted it.
//!
//! Needs a tokio runtime: [`Door::bind`] and [`DoorRoute`]'s first dial are called inside one.

mod cert;
mod door;
mod route;
mod session;

pub use cert::{CertError, CertParts, DoorCert, BACKDATE, VALIDITY};
pub use door::{Admit, Door, DoorOptions};
pub use route::{DoorRoute, Sign};
pub use session::relayed_from;

/// The word this route and its sessions are reported by.
pub const ROUTE: &str = reach_core::path::route::WEBTRANSPORT;
/// The path a client's WebTransport request names. Any other is answered 404 before a session exists.
pub const PATH: &str = "/reach/1";
