//! Media riders for reach (proposed): live audio and video carried as datagrams on a
//! reach [`Session`](reach_core::session::Session), beside a control stream.
//!
//! Reach joins two paired nodes; a media rider is what then crosses the join when the bytes are a clocked stream
//! rather than a request. The library holds only open formats:
//!
//! - [`rider`]: the closed table of media riders this library offers (a selected list, not an
//!   open registration) and the [`rider::Registry`] of streams one session declared.
//! - [`rtp`]: the RTP fixed header (RFC 3550), written and read.
//! - [`audio`]: AES67-style linear PCM (L24 per RFC 3190, L16 per RFC 3551) at 44.1, 48 or 96 kHz with AES67's
//!   packet times: a [`audio::Packetizer`], a [`audio::Depacketizer`] that accounts for loss, reordering,
//!   duplicates, sequence wrap and timestamp continuity, and the [`audio::Report`] a receiver sends back.
//! - [`video`]: whole video frames cut into datagrams and put back together, with a bound on what a peer can make
//!   the receiver hold.
//! - [`clock`]: the clock domain a stream's timestamps count in (a free-running sender clock or PTP) and the
//!   RFC 7273 `direct` mapping from PTP time to an RTP timestamp.
//! - [`omt`]: Open Media Transport 1.0 frames (an open, published wire) read and written without I/O, so an OMT frame
//!   crosses a session verbatim inside `video-frames`; OMT's own TCP endpoint and its VMX codec stay in a bridge.
//! - [`link`]: the two-byte envelope that names a datagram's rider and stream, and [`link::MediaLink`], which sends
//!   and receives declared streams on a session.
//!
//! What stays out of this crate, by rule: any vendor SDK (NDI is bridged in vulpine behind its own crate; Dante
//! interoperates through its AES67 mode, so no Audinate code is needed), any socket, any async runtime, and any
//! vulpine type. Nothing here is served by a porter yet: there is no ALPN and no grant word for a media rider until
//! its design is accepted.

pub mod audio;
pub mod clock;
pub mod link;
pub mod omt;
pub mod rider;
pub mod rtp;
pub mod video;
