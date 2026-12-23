//! One WebTransport session as a [`reach_core::session::Session`], for both ends.

use std::sync::{Arc, Mutex, PoisonError};

use reach_core::path::{via, OpenError, PathReport};
use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Pipe, RecvPipe, SendPipe, Session,
};
use reach_core::PeerId;
use tokio::runtime::Handle;
use web_transport_noq as wt;
use wt::noq;

use crate::ROUTE;

/// How a session ended, in the contract's words. A WebTransport close carries its code and reason; anything else
/// carries the transport's own description, which names no key.
pub(crate) fn ended(err: &wt::SessionError) -> Ended {
    match err {
        wt::SessionError::WebTransportError(wt::WebTransportError::Closed(code, reason)) => Ended {
            code: Some(*code),
            reason: reason.clone(),
        },
        wt::SessionError::ConnectionError(noq::ConnectionError::LocallyClosed) => Ended {
            code: None,
            reason: "closed here".to_string(),
        },
        other => Ended {
            code: None,
            reason: other.to_string(),
        },
    }
}

pub(crate) fn open_error(what: &str, err: impl std::fmt::Display) -> OpenError {
    OpenError::new(ROUTE, format!("{what}: {err}"))
}

struct Send(wt::SendStream);

impl SendPipe for Send {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        Box::pin(async move {
            self.0.write_all(bytes).await.map_err(|err| match err {
                wt::WriteError::Stopped(code) => Ended {
                    code: Some(code),
                    reason: "the stream was stopped".to_string(),
                },
                wt::WriteError::SessionError(lost) => ended(&lost),
                other => Ended {
                    code: None,
                    reason: other.to_string(),
                },
            })
        })
    }

    fn finish(&mut self) -> Result<(), Ended> {
        self.0.finish().map_err(|err| Ended {
            code: None,
            reason: err.to_string(),
        })
    }

    fn reset(&mut self, code: u32) {
        // Already finished or reset: there is nothing left to abandon.
        let _closed = self.0.reset(code);
    }
}

struct Recv(wt::RecvStream);

impl RecvPipe for Recv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(async move {
            self.0.read(buf).await.map_err(|err| match err {
                wt::ReadError::Reset(code) => Ended {
                    code: Some(code),
                    reason: "the stream was reset".to_string(),
                },
                wt::ReadError::SessionError(lost) => ended(&lost),
                other => Ended {
                    code: None,
                    reason: other.to_string(),
                },
            })
        })
    }

    fn stop(&mut self, code: u32) {
        // Already read to its end or stopped: there is nothing left to stop.
        let _closed = self.0.stop(code);
    }
}

pub(crate) fn pipe(send: wt::SendStream, recv: wt::RecvStream) -> Pipe {
    Pipe {
        send: Box::new(Send(send)),
        recv: Box::new(Recv(recv)),
    }
}

/// What a session shares between its handle and the door's registry of live sessions.
pub(crate) struct Inner {
    pub(crate) session: wt::Session,
    pub(crate) peer: PeerId,
    pub(crate) alpn: &'static [u8],
    pub(crate) service: String,
    /// The last address seen of the relayed flow that carries this session, when it came in through a relay.
    /// [`Inner::flow`] looks again.
    pub(crate) relayed: Option<Mutex<std::net::SocketAddr>>,
    /// Closing writes the close capsule from a task, so a close called from outside the runtime still has one.
    pub(crate) runtime: Handle,
}

impl Inner {
    /// The relayed flow that carries this session now: when the client's address changes, QUIC follows it onto a new
    /// one. The last one seen, once the connection is over.
    pub(crate) fn flow(&self) -> Option<std::net::SocketAddr> {
        let mut last = self
            .relayed
            .as_ref()?
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let connection: &noq::Connection = &self.session;
        let now = connection
            .path(noq::PathId::ZERO)
            .and_then(|path| path.remote_address().ok());
        if let Some(now) = now {
            *last = now;
        }
        Some(*last)
    }

    pub(crate) fn close(&self, code: u32, reason: &[u8]) {
        let _inside = self.runtime.enter();
        self.session.close(code, reason);
    }
}

/// One admitted WebTransport session. Dropping the last handle closes the connection.
#[derive(Clone)]
pub(crate) struct WtSession(pub(crate) Arc<Inner>);

/// The relayed flow's address `session` arrives from now: None for a session dialed straight in, or one that is not a
/// session of this door.
pub fn relayed_from(session: &dyn Session) -> Option<std::net::SocketAddr> {
    let session: &WtSession = session.as_any()?.downcast_ref()?;
    session.0.flow()
}

impl Session for WtSession {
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
        let max = self.0.session.max_datagram_size();
        Caps {
            datagram_max: (max > 0).then_some(max),
        }
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        Box::pin(async move {
            let (send, recv) = self
                .0
                .session
                .open_bi()
                .await
                .map_err(|err| open_error("open stream", ended(&err)))?;
            Ok(pipe(send, recv))
        })
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        Box::pin(async move {
            let (send, recv) = self
                .0
                .session
                .accept_bi()
                .await
                .map_err(|err| ended(&err))?;
            Ok(pipe(send, recv))
        })
    }

    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        Box::pin(async move {
            let send = self
                .0
                .session
                .open_uni()
                .await
                .map_err(|err| open_error("open stream", ended(&err)))?;
            Ok(Box::new(Send(send)) as Box<dyn SendPipe>)
        })
    }

    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        Box::pin(async move {
            let recv = self
                .0
                .session
                .accept_uni()
                .await
                .map_err(|err| ended(&err))?;
            Ok(Box::new(Recv(recv)) as Box<dyn RecvPipe>)
        })
    }

    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        if self.0.session.close_reason().is_some() {
            return Err(DatagramError::Closed);
        }
        let max = self.0.session.max_datagram_size();
        if max == 0 {
            return Err(DatagramError::Unsupported);
        }
        if bytes.len() > max {
            return Err(DatagramError::TooLarge);
        }
        self.0
            .session
            .send_datagram(bytes)
            .map_err(|err| match err {
                wt::SessionError::SendDatagramError(noq::SendDatagramError::TooLarge) => {
                    DatagramError::TooLarge
                }
                wt::SessionError::SendDatagramError(
                    noq::SendDatagramError::UnsupportedByPeer | noq::SendDatagramError::Disabled,
                ) => DatagramError::Unsupported,
                _ => DatagramError::Closed,
            })
    }

    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        Box::pin(async move {
            self.0
                .session
                .read_datagram()
                .await
                .map_err(|err| ended(&err))
        })
    }

    /// A door is dialed at an address: there is no relay in this path. The round trip is the connection's own.
    fn path(&self) -> PathReport {
        let connection: &noq::Connection = &self.0.session;
        PathReport {
            via: Some(if self.0.relayed.is_some() {
                via::DOOR_RELAY
            } else {
                via::DIRECT
            }),
            rtt_ms: connection
                .rtt(noq::PathId::ZERO)
                .map(|rtt| u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX)),
            punch_ms: None,
        }
    }

    /// The UDP datagrams received on this connection: its keep-alives move it every few seconds.
    fn heard(&self) -> Option<u64> {
        let connection: &noq::Connection = &self.0.session;
        Some(connection.stats().udp_rx.datagrams)
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(code, reason);
    }

    fn ended(&self) -> Option<Ended> {
        self.0.session.close_reason().map(|err| ended(&err))
    }

    fn closed(&self) -> BoxFuture<'_, Ended> {
        Box::pin(async move { ended(&self.0.session.closed().await) })
    }
}
