//! The iroh adapter's side of the reach seams: an iroh connection as a
//! [`reach_core::session::Session`], [`IrohRoute`] as a [`reach_core::session::Route`], and a gated listener that
//! hands admitted connections out as sessions.
//!
//! - [`IrohSession`] wraps one [`Connection`]: its streams, its datagrams, the key the TLS handshake proved and the
//!   path it is on. Nothing is copied: a datagram's `Bytes` goes to iroh as it came.
//! - [`Listening`] binds an endpoint with the accept rule installed ([`Gate`], as the helper installs it) and serves
//!   the ALPNs it is given. The gate decides at the handshake, before any handler runs, so what
//!   [`Listener::accept`] yields is already admitted: its [`Incoming::admit`] only hands the session over.
//!
//! The helper (the host's `serve`) does not use [`Listening`] yet: its bridges and protocol handlers still take
//! the connection directly. They move onto [`Session`] one protocol at a time.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError};

use iroh::endpoint::{
    Connection, ConnectionError, ReadError, RecvStream, SendDatagramError, SendStream, VarInt,
    WriteError,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointId, SecretKey};
/// The seam's types, re-exported so a crate that links this adapter names them through it.
pub use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Incoming, Listener, Pipe, RecvPipe, Route,
    SendPipe, Session,
};
use reach_core::PeerId;
use tokio::sync::{mpsc, Mutex};

use crate::attest::{peer_id, AttestPolicy};
use crate::helper::Gate;
use crate::pairing::Store;
use crate::{open_error, path_report, EndpointPlan, IrohRoute, OpenError, PathReport};

/// The iroh endpoint id a [`PeerId`] names: the same 32 bytes. None when they are not an Ed25519 public key.
pub fn endpoint_id(peer: &PeerId) -> Option<EndpointId> {
    EndpointId::from_bytes(peer.as_bytes()).ok()
}

fn code_of(code: VarInt) -> Option<u32> {
    u32::try_from(code.into_inner()).ok()
}

/// How a connection ended, in the contract's words. An application close carries its code and reason; anything else
/// carries iroh's own description, which names no key.
fn ended(err: &ConnectionError) -> Ended {
    match err {
        ConnectionError::ApplicationClosed(close) => Ended {
            code: code_of(close.error_code),
            reason: String::from_utf8_lossy(&close.reason).into_owned(),
        },
        other => Ended {
            code: None,
            reason: other.to_string(),
        },
    }
}

struct IrohSend(SendStream);

impl SendPipe for IrohSend {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        Box::pin(async move {
            self.0.write_all(bytes).await.map_err(|err| match err {
                WriteError::Stopped(code) => Ended {
                    code: code_of(code),
                    reason: "the stream was stopped".to_string(),
                },
                WriteError::ConnectionLost(lost) => ended(&lost),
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
        let _closed = self.0.reset(VarInt::from_u32(code));
    }
}

struct IrohRecv(RecvStream);

impl RecvPipe for IrohRecv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(async move {
            self.0.read(buf).await.map_err(|err| match err {
                ReadError::Reset(code) => Ended {
                    code: code_of(code),
                    reason: "the stream was reset".to_string(),
                },
                ReadError::ConnectionLost(lost) => ended(&lost),
                other => Ended {
                    code: None,
                    reason: other.to_string(),
                },
            })
        })
    }

    fn stop(&mut self, code: u32) {
        // Already read to its end or stopped: there is nothing left to stop.
        let _closed = self.0.stop(VarInt::from_u32(code));
    }
}

fn pipe(send: SendStream, recv: RecvStream) -> Pipe {
    Pipe {
        send: Box::new(IrohSend(send)),
        recv: Box::new(IrohRecv(recv)),
    }
}

/// One iroh connection as a reach session.
#[derive(Debug, Clone)]
pub struct IrohSession(Connection);

impl IrohSession {
    pub fn new(connection: Connection) -> Self {
        IrohSession(connection)
    }

    /// The connection underneath, for what the contract does not carry (iroh's own path events, its stats).
    pub fn connection(&self) -> &Connection {
        &self.0
    }
}

impl Session for IrohSession {
    fn peer(&self) -> PeerId {
        peer_id(self.0.remote_id())
    }

    fn alpn(&self) -> &[u8] {
        self.0.alpn()
    }

    fn caps(&self) -> Caps {
        Caps {
            datagram_max: self.0.max_datagram_size(),
        }
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        Box::pin(async move {
            let (send, recv) = self
                .0
                .open_bi()
                .await
                .map_err(|err| open_error("open stream", err))?;
            Ok(pipe(send, recv))
        })
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        Box::pin(async move {
            let (send, recv) = self.0.accept_bi().await.map_err(|err| ended(&err))?;
            Ok(pipe(send, recv))
        })
    }

    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        Box::pin(async move {
            let send = self
                .0
                .open_uni()
                .await
                .map_err(|err| open_error("open stream", err))?;
            Ok(Box::new(IrohSend(send)) as Box<dyn SendPipe>)
        })
    }

    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        Box::pin(async move {
            let recv = self.0.accept_uni().await.map_err(|err| ended(&err))?;
            Ok(Box::new(IrohRecv(recv)) as Box<dyn RecvPipe>)
        })
    }

    /// The UDP datagrams received on this connection: iroh's keep-alives move it every few seconds.
    fn heard(&self) -> Option<u64> {
        Some(self.0.stats().udp_rx.datagrams)
    }

    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        self.0.send_datagram(bytes).map_err(|err| match err {
            SendDatagramError::TooLarge => DatagramError::TooLarge,
            SendDatagramError::UnsupportedByPeer | SendDatagramError::Disabled => {
                DatagramError::Unsupported
            }
            SendDatagramError::ConnectionLost(_) => DatagramError::Closed,
        })
    }

    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        Box::pin(async move { self.0.read_datagram().await.map_err(|err| ended(&err)) })
    }

    fn path(&self) -> PathReport {
        path_report(&self.0)
    }

    fn close(&self, code: u32, reason: &[u8]) {
        self.0.close(VarInt::from_u32(code), reason);
    }

    fn ended(&self) -> Option<Ended> {
        self.0.close_reason().map(|err| ended(&err))
    }

    fn closed(&self) -> BoxFuture<'_, Ended> {
        Box::pin(async move { ended(&self.0.closed().await) })
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }
}

impl Route for IrohRoute {
    fn kind(&self) -> &'static str {
        crate::ROUTE_KIND
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move {
            let connection = self
                .endpoint
                .connect(self.gateway.clone(), alpn)
                .await
                .map_err(|err| open_error("connect", err))?;
            *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(connection.clone());
            Ok(Box::new(IrohSession(connection)) as Box<dyn Session>)
        })
    }

    fn path(&self) -> PathReport {
        IrohRoute::path(self)
    }
}

/// The router's handler for a listened ALPN: every connection the gate admitted goes to the listener's queue.
#[derive(Debug, Clone)]
struct Handover {
    queue: mpsc::UnboundedSender<Connection>,
    admitted: Arc<AtomicU64>,
}

impl ProtocolHandler for Handover {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        // The listener was dropped: nobody will take the session, so it ends here.
        if self.queue.send(connection.clone()).is_err() {
            connection.close(VarInt::from_u32(reach_core::close::REFUSED), b"not served");
        }
        connection.closed().await;
        Ok(())
    }
}

/// A connection the gate admitted, waiting for its owner to take it.
struct Admitted(Connection);

impl Incoming for Admitted {
    fn peer(&self) -> PeerId {
        peer_id(self.0.remote_id())
    }

    fn alpn(&self) -> &[u8] {
        self.0.alpn()
    }

    fn admit(self: Box<Self>) -> BoxFuture<'static, Result<Box<dyn Session>, OpenError>> {
        Box::pin(std::future::ready(Ok(
            Box::new(IrohSession(self.0)) as Box<dyn Session>
        )))
    }

    fn refuse(self: Box<Self>, code: u32, reason: &[u8]) {
        self.0.close(VarInt::from_u32(code), reason);
    }
}

/// An endpoint with the accept rule installed, serving a set of ALPNs as sessions.
pub struct Listening {
    router: Router,
    gate: Gate,
    queue: Mutex<mpsc::UnboundedReceiver<Connection>>,
    admitted: Arc<AtomicU64>,
}

impl Listening {
    /// Bind an endpoint with `key` under `plan`, install the accept rule over `store`'s paired list, and serve
    /// `alpns`. `same_host` adds the Unix-socket carrier at that path, as the helper does.
    ///
    /// An ALPN not in `alpns` is refused at the handshake. One in `alpns` reaches [`Listener::accept`] only from a
    /// key whose row grants it; every other connection is closed with the rule's code before a byte is read.
    pub async fn bind(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        policy: AttestPolicy,
        alpns: &[&[u8]],
        same_host: Option<PathBuf>,
    ) -> Result<Self, OpenError> {
        Self::bound(store, key, plan, policy, alpns, same_host, false).await
    }

    /// [`Listening::bind`] for a gateway that also takes sessions through a forwarder: it serves
    /// `vulpine/hop/1` to rows that grant it and carries what a forwarder brings on its own hop carrier, as the
    /// helper does with `[reach] hop` on. A carried connection meets the same accept rule under its own key, and
    /// one whose key is not the key its forwarder asked about is refused first.
    pub async fn bind_carrying(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        policy: AttestPolicy,
        alpns: &[&[u8]],
    ) -> Result<Self, OpenError> {
        Self::bound(store, key, plan, policy, alpns, None, true).await
    }

    async fn bound(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        policy: AttestPolicy,
        alpns: &[&[u8]],
        same_host: Option<PathBuf>,
        hop: bool,
    ) -> Result<Self, OpenError> {
        let gate = Gate::with_policy(store, policy);
        let mut builder = crate::builder(plan).secret_key(key).hooks(gate.clone());
        if let Some(path) = same_host {
            builder = builder.add_custom_transport(crate::local::UnixTransport::new(path));
        }
        let carrier = hop.then(crate::hop::HopCarrier::new);
        if let Some(carrier) = &carrier {
            builder = builder.add_custom_transport(carrier.transport());
        }
        let endpoint = crate::bind_gate::bind(builder)
            .await
            .map_err(|err| open_error("bind", err))?;
        let (queue, taken) = mpsc::unbounded_channel();
        let admitted = Arc::new(AtomicU64::new(0));
        let handover = Handover {
            queue,
            admitted: Arc::clone(&admitted),
        };
        let mut router = Router::builder(endpoint);
        for alpn in alpns {
            router = router.accept(*alpn, handover.clone());
        }
        if let Some(carrier) = carrier {
            gate.set_hop(carrier.clone());
            let server = crate::hop::HopServer::new(gate.clone(), carrier);
            router = router.accept(crate::hop::HOP_ALPN, server);
        }
        Ok(Listening {
            router: router.spawn(),
            gate,
            queue: Mutex::new(taken),
            admitted,
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    /// The accept rule's gate: revoke through it, so a revoked key's live sessions are closed.
    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// How many connections the gate admitted and this listener was handed, so far.
    pub fn admitted(&self) -> u64 {
        self.admitted.load(Ordering::SeqCst)
    }

    pub async fn shutdown(self) {
        let _stopped = self.router.shutdown().await;
    }
}

impl Listener for Listening {
    fn accept(&self) -> BoxFuture<'_, Result<Box<dyn Incoming>, Ended>> {
        Box::pin(async move {
            match self.queue.lock().await.recv().await {
                Some(connection) => Ok(Box::new(Admitted(connection)) as Box<dyn Incoming>),
                None => Err(Ended {
                    code: None,
                    reason: "the listener is shut down".to_string(),
                }),
            }
        })
    }
}
