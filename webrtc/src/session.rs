//! One door connection as a [`reach_core::session::Session`], for both ends.

use std::sync::Arc;

use reach_core::close;
use reach_core::door_rtc::DATAGRAM_MAX;
use reach_core::path::{via, OpenError, PathReport};
use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Pipe, RecvPipe, SendPipe, Session,
};
use reach_core::PeerId;

use crate::mux::Link;
use crate::ROUTE;

pub(crate) fn open_error(what: &str, err: impl std::fmt::Display) -> OpenError {
    OpenError::new(ROUTE, format!("{what}: {err}"))
}

/// What a session's handles share. The last one dropped closes the session.
pub(crate) struct Inner {
    pub link: Arc<Link>,
    /// The key at the far end: the one the hello proved (at the door), or the gateway the pins came from.
    pub peer: PeerId,
    pub alpn: &'static [u8],
    pub service: String,
    /// The relayed flow's address this session's first packet arrived from, when it came in
    /// through a relay.
    pub relayed: Option<std::net::SocketAddr>,
}

impl Inner {
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.link.close(code, reason);
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.link.close(close::DONE, b"");
    }
}

/// A session through a WebRTC door.
pub(crate) struct RtcSession(pub Arc<Inner>);

/// The relayed flow's address `session` arrived from: None for a session dialed straight in, or one that is not a
/// session of this door.
pub fn relayed_from(session: &dyn Session) -> Option<std::net::SocketAddr> {
    let session: &RtcSession = session.as_any()?.downcast_ref()?;
    session.0.relayed
}

impl Session for RtcSession {
    fn peer(&self) -> PeerId {
        self.0.peer
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn alpn(&self) -> &[u8] {
        self.0.alpn
    }

    fn caps(&self) -> Caps {
        Caps {
            datagram_max: Some(DATAGRAM_MAX),
        }
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        let link = &self.0.link;
        let opened = link
            .open(false)
            .map(|stream| link.pipe(stream))
            .map_err(|ended| open_error("open a stream", ended));
        Box::pin(std::future::ready(opened))
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        Box::pin(async move {
            let link = &self.0.link;
            Ok(link.pipe(link.accept(false).await?))
        })
    }

    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        let link = &self.0.link;
        let opened = link
            .open(true)
            .map(|stream| link.send_half(stream))
            .map_err(|ended| open_error("open a stream", ended));
        Box::pin(std::future::ready(opened))
    }

    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        Box::pin(async move {
            let link = &self.0.link;
            Ok(link.recv_half(link.accept(true).await?))
        })
    }

    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        self.0.link.send_datagram(bytes)
    }

    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        Box::pin(self.0.link.recv_datagram())
    }

    fn path(&self) -> PathReport {
        PathReport {
            via: Some(if self.0.relayed.is_some() {
                via::DOOR_RELAY
            } else {
                via::DIRECT
            }),
            rtt_ms: None,
            punch_ms: None,
        }
    }

    fn heard(&self) -> Option<u64> {
        Some(self.0.link.heard())
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason);
    }

    fn ended(&self) -> Option<Ended> {
        self.0.link.ended()
    }

    fn closed(&self) -> BoxFuture<'_, Ended> {
        Box::pin(self.0.link.closed())
    }
}
