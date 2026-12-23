//! The `vulpine-reach` helper's own crate: what the reach_iroh carrier library leaves out.
//!
//! Everything the library exports is re-exported here, so the binary and its tests name one crate. This crate adds
//! the relay door's side of `vulpine/door/1` ([`door_relay`], over the `door-relay` crate), the browser doors
//! ([`door`], feature `door`), the Info.plist the binary links on macOS ([`info_plist`]) and the operator-chosen
//! attestation signer ([`attest::CommandAttester`]).

pub use reach_iroh::*;

/// The library's attestation module, plus the signer program the relay door's crate holds.
pub mod attest {
    pub use reach_iroh::attest::*;

    /// The operator-chosen signer program (`--attest-with PROGRAM`): the relay door's crate holds it, so a relay
    /// built alone pairs the same way.
    pub use reach_door_relay::attest::CommandAttester;
}

#[cfg(feature = "door")]
pub mod door;
pub mod door_relay;
pub mod info_plist;
pub mod vulpine_names;
