//! Reach's WebRTC door: the way in for a browser that has no WebTransport, over data
//! channels, with no signaling server.
//!
//! - [`Door`] listens on one UDP port. A client's first ICE check makes its connection; DTLS (the door's
//!   [`Cert`]) and SCTP follow on the same socket; the door hello ([`reach_core::door`]) runs on the reliable
//!   channel; each admitted session is handed out through [`reach_core::session::Listener`]. Who is admitted is
//!   the caller's [`Admit`]: the door holds no paired list.
//! - [`DoorRoute`] is the native client: a [`reach_core::session::Route`] that pins the door's certificate by
//!   hash, as a browser does, and answers the hello with a key it is handed a signer for. Tests, the conformance
//!   kit and a native client use it; a browser uses the TypeScript client.
//!
//! Nothing is negotiated, because there is nobody to negotiate through: the ICE name and password, the SCTP port
//! and the two channels are fixed by the contract ([`reach_core::door_rtc`]), and a client builds the door's half
//! of the session description from the door's address and its certificate's hash.
//!
//! What each layer proves:
//!
//! - The door's ICE name and password are public and prove nothing.
//! - The DTLS certificate proves the door to the client, by the hash the client pinned.
//! - Nothing proves the client until the hello: the door reads no protocol byte, and lets the client open no
//!   stream, before the hello has proved a key and [`Admit`] has admitted it.
//!
//! The door does not punch through a NAT from its side and uses no STUN or TURN server: a client reaches it where
//! it can reach the door's address, which is the LAN or a published port.
//!
//! Needs a tokio runtime: [`Door::bind`] and [`DoorRoute`]'s dials are called inside one.

mod cert;
mod crypto;
mod door;
mod engine;
mod mux;
mod route;
mod session;

pub use cert::Cert;
pub use door::{Door, DoorOptions};
pub use reach_core::door::Admit;
pub use route::{DoorRoute, Sign};
pub use session::relayed_from;

/// The word this route and its sessions are reported by.
pub const ROUTE: &str = reach_core::path::route::WEBRTC;
