//! The listening side: WebTransport in, the door hello, admitted sessions out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use reach_core::door::{self, Answer, Challenge, Verdict, NONCE_BYTES};
use reach_core::door_relay::plain;
use reach_core::door_seats::{self, Seat, Seats, Source};
use reach_core::path::OpenError;
use reach_core::session::{BoxFuture, Ended, Incoming, Listener, Pipe, Session};
use reach_core::{close, PeerId};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinHandle;
use web_transport_noq as wt;
use wt::noq;
use wt::noq::rustls;

use crate::cert::DoorCert;
use crate::session::{open_error, pipe, Inner, WtSession};
use crate::PATH;

/// How long a refused client is given to read its verdict and leave before the door closes the session itself.
const LINGER: Duration = Duration::from_secs(2);

pub use reach_core::door::Admit;

/// What a door serves and how patient it is.
#[derive(Debug, Clone)]
pub struct DoorOptions {
    /// The protocols served ([`reach_core::alpn`]). Any other is refused, whatever the key's row grants.
    pub alpns: Vec<&'static [u8]>,
    /// From the session's start to the client's answer. A client that says nothing is closed then.
    pub hello_timeout: Duration,
    /// How many hellos may be in flight at once. An arrival over it is answered 503 before a session exists.
    pub hellos_max: usize,
    /// How many of those one source address may hold. A source's next arrival past it ends its own
    /// oldest hello, so one sender's sessions crowd only itself. A relayed flow is a source of its own.
    pub hellos_per_source: usize,
    /// A session that hears nothing for this long is over.
    pub idle_timeout: Duration,
    /// How often an idle session is kept alive.
    pub keep_alive: Duration,
    /// The local addresses relayed flows arrive from. A session from one of them reports its path as
    /// `door-relay`. Empty (the default) unless a relay door feeds this one.
    pub relayed: reach_core::door_relay::Relayed,
}

impl DoorOptions {
    pub fn serving(alpns: &[&'static [u8]]) -> Self {
        DoorOptions {
            alpns: alpns.to_vec(),
            hello_timeout: Duration::from_secs(5),
            hellos_max: 64,
            hellos_per_source: door_seats::PER_SOURCE,
            idle_timeout: Duration::from_secs(30),
            keep_alive: Duration::from_secs(5),
            relayed: reach_core::door_relay::Relayed::default(),
        }
    }
}

struct Shared {
    admit: Arc<dyn Admit>,
    options: DoorOptions,
    /// The certificate served to new connections; replaced by [`Door::rotate`].
    fingerprint: Mutex<[u8; 32]>,
    random: SystemRandom,
    hellos: Arc<Semaphore>,
    /// The pending hellos by source, each with its connection so a displaced one can be ended.
    seats: Arc<Seats<noq::Connection>>,
    queue: mpsc::UnboundedSender<WtSession>,
    admitted: AtomicU64,
    /// The live sessions of each key, so revoking a key closes them.
    live: Mutex<HashMap<PeerId, Vec<Weak<Inner>>>>,
    runtime: Handle,
}

impl Shared {
    /// What the door decides for an answer: the protocol's ALPN when admitted, the verdict to send when not.
    /// The proof is checked first, so a client that holds no private key learns nothing about who is paired.
    fn decide(&self, challenge: &Challenge, answer: &Answer) -> Result<&'static [u8], Verdict> {
        door::decide(self.admit.as_ref(), &self.options.alpns, challenge, answer)
    }

    fn challenge(&self) -> Option<Challenge> {
        let mut nonce = [0u8; NONCE_BYTES];
        self.random.fill(&mut nonce).ok()?;
        Some(Challenge {
            nonce,
            fingerprint: *self
                .fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        })
    }

    /// One arrival, from its WebTransport request to the listener's queue or a closed session.
    async fn arrive(self: Arc<Self>, request: wt::Request) {
        if request.url.path() != PATH || request.url.query().is_some() {
            turn_back(request, wt::http::StatusCode::NOT_FOUND).await;
            return;
        }
        let Ok(session) = request.ok().await else {
            return;
        };
        let Some(challenge) = self.challenge() else {
            session.close(close::REFUSED, b"no nonce");
            return;
        };
        let asked = tokio::time::timeout(self.options.hello_timeout, async {
            // The door opens the hello's stream and writes first: a stream is seen by the far side only once
            // its opener has written to it.
            let (send, recv) = session.open_bi().await.ok()?;
            let mut pipe = pipe(send, recv);
            let answer = door::offer(&mut pipe, &challenge).await;
            Some((pipe, answer))
        })
        .await;
        let (mut pipe, answer) = match asked {
            Ok(Some((pipe, Ok(answer)))) => (pipe, answer),
            Ok(Some((_pipe, Err(err)))) => {
                session.close(close::REFUSED, err.as_str().as_bytes());
                return;
            }
            Ok(None) => return,
            Err(_) => {
                session.close(close::REFUSED, b"hello timed out");
                return;
            }
        };
        let protocol = match self.decide(&challenge, &answer) {
            Ok(protocol) => protocol,
            Err(verdict) => {
                self.turn_away(&session, &mut pipe, &verdict).await;
                return;
            }
        };
        if door::rule(&mut pipe, &Verdict::admitted()).await.is_err() {
            session.close(close::REFUSED, b"hello cut");
            return;
        }
        let relayed = {
            let connection: &noq::Connection = &session;
            // The address the session's first path arrived from. A path that is already closed marks nothing.
            connection
                .path(noq::PathId::ZERO)
                .and_then(|path| path.remote_address().ok())
                .filter(|from| self.options.relayed.contains(from))
        };
        let inner = Arc::new(Inner {
            session,
            peer: answer.peer,
            alpn: protocol,
            service: answer.service.clone(),
            relayed: relayed.map(Mutex::new),
            runtime: self.runtime.clone(),
        });
        {
            let mut live = self.live.lock().unwrap_or_else(PoisonError::into_inner);
            let sessions = live.entry(answer.peer).or_default();
            sessions.retain(|session| session.strong_count() > 0);
            sessions.push(Arc::downgrade(&inner));
        }
        // The key may have been revoked between the decision and the registry: a revoke that ran in that gap found
        // nothing to close. Asking again now closes that gap.
        if self
            .admit
            .admit(&answer.peer, protocol, &answer.service)
            .refusal()
            .is_some()
        {
            inner.close(close::REVOKED, b"revoked");
            return;
        }
        self.admitted.fetch_add(1, Ordering::SeqCst);
        let handed = WtSession(inner);
        // The listener was dropped: nobody will take the session, so it ends here.
        if let Err(mpsc::error::SendError(unserved)) = self.queue.send(handed) {
            unserved.0.close(close::REFUSED, b"not served");
        }
    }

    /// Send a refusal, give the client a moment to read it and leave, then close.
    async fn turn_away(&self, session: &wt::Session, pipe: &mut Pipe, verdict: &Verdict) {
        if door::rule(pipe, verdict).await.is_ok() {
            let _left = tokio::time::timeout(LINGER, session.closed()).await;
        }
        session.close(verdict.code, verdict.reason.as_bytes());
    }
}

/// A WebTransport door: listening, with the hello in front of every session.
pub struct Door {
    shared: Arc<Shared>,
    endpoint: noq::Endpoint,
    queue: tokio::sync::Mutex<mpsc::UnboundedReceiver<WtSession>>,
    accepting: JoinHandle<()>,
}

fn server_config(cert: &DoorCert, options: &DoorOptions) -> Result<noq::ServerConfig, OpenError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| open_error("tls", err))?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der()], cert.key())
        .map_err(|err| open_error("certificate", err))?;
    tls.alpn_protocols = vec![wt::ALPN.as_bytes().to_vec()];
    let crypto = noq::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|err| open_error("tls", err))?;
    let mut config = noq::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = noq::TransportConfig::default();
    let idle = noq::IdleTimeout::try_from(options.idle_timeout)
        .map_err(|_| open_error("options", "the idle timeout is too long"))?;
    transport.max_idle_timeout(Some(idle));
    transport.keep_alive_interval(Some(options.keep_alive));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

impl Door {
    /// Listen on `addr` (UDP) with `cert`, serving `options.alpns` to whoever `admit` admits. Called inside a
    /// tokio runtime, which the door's tasks then run on.
    pub fn bind(
        addr: SocketAddr,
        cert: &DoorCert,
        admit: Arc<dyn Admit>,
        options: DoorOptions,
    ) -> Result<Self, OpenError> {
        let runtime = Handle::try_current().map_err(|_| open_error("bind", "no tokio runtime"))?;
        let config = server_config(cert, &options)?;
        let endpoint =
            noq::Endpoint::server(config, addr).map_err(|err| open_error("bind", err))?;
        let (queue, taken) = mpsc::unbounded_channel();
        let shared = Arc::new(Shared {
            admit,
            hellos: Arc::new(Semaphore::new(options.hellos_max)),
            seats: Seats::new(options.hellos_per_source),
            options,
            fingerprint: Mutex::new(cert.fingerprint()),
            random: SystemRandom::new(),
            queue,
            admitted: AtomicU64::new(0),
            live: Mutex::new(HashMap::new()),
            runtime,
        });
        let accepting = tokio::spawn(accept_loop(
            wt::Server::new(endpoint.clone()),
            Arc::clone(&shared),
        ));
        Ok(Door {
            shared,
            endpoint,
            queue: tokio::sync::Mutex::new(taken),
            accepting,
        })
    }

    /// The address the door is bound to (its port, when it was bound to port 0).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.endpoint.local_addr().ok()
    }

    /// The SHA-256 of the certificate the door serves: what a client pins.
    pub fn fingerprint(&self) -> [u8; 32] {
        *self
            .shared
            .fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Serve `cert` to every connection from now on. Sessions already open stay open: their certificate was
    /// checked when they were made.
    pub fn rotate(&self, cert: &DoorCert) -> Result<(), OpenError> {
        let config = server_config(cert, &self.shared.options)?;
        let mut fingerprint = self
            .shared
            .fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.endpoint.set_server_config(Some(config));
        *fingerprint = cert.fingerprint();
        Ok(())
    }

    /// Ask [`Admit`] again about every live session and close with `REVOKED` each one it no longer admits. The
    /// caller runs this after its paired list changed. A session that came through a relay whose
    /// flow is gone (the relay left, or its row was revoked) has no path left, and is closed with `REFUSED`.
    /// Returns how many sessions were closed.
    pub fn recheck(&self) -> usize {
        let mut closed = 0;
        for session in self.live() {
            let open = session.session.close_reason().is_none();
            let refused = || {
                self.shared
                    .admit
                    .admit(&session.peer, session.alpn, &session.service)
                    .refusal()
                    .is_some()
            };
            let stranded = session
                .flow()
                .is_some_and(|from| !self.shared.options.relayed.contains(&from));
            if open && refused() {
                session.close(close::REVOKED, b"revoked");
                closed += 1;
            } else if open && stranded {
                session.close(close::REFUSED, b"relay gone");
                closed += 1;
            }
        }
        closed
    }

    /// The relayed flow whose local address was `from` ended: close with `REFUSED` the sessions it carries, which have
    /// no path left, and the hellos it left unfinished. A session that has moved to another flow stays. Asks [`Admit`]
    /// nothing, so a flow's end costs no other session anything. Returns how many sessions were closed.
    pub fn flow_ended(&self, from: &SocketAddr) -> usize {
        let mut closed = 0;
        for session in self.live() {
            let carried = session.flow().is_some_and(|at| plain(&at) == plain(from));
            if carried && session.session.close_reason().is_none() {
                session.close(close::REFUSED, b"relay gone");
                closed += 1;
            }
        }
        for hello in self.shared.seats.clear(Source::flow(from)) {
            hello.close(close::REFUSED.into(), b"relay gone");
        }
        closed
    }

    fn live(&self) -> Vec<Arc<Inner>> {
        let mut live = self
            .shared
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        live.retain(|_, sessions| {
            sessions.retain(|session| session.strong_count() > 0);
            !sessions.is_empty()
        });
        live.values().flatten().filter_map(Weak::upgrade).collect()
    }

    /// How many sessions the door has admitted so far.
    pub fn admitted(&self) -> u64 {
        self.shared.admitted.load(Ordering::SeqCst)
    }

    /// Close every live session of `peer` with `REVOKED`. The caller takes the key out of what its [`Admit`] reads
    /// first, so the key's next hello is refused too.
    pub fn revoke(&self, peer: &PeerId) {
        let sessions = self
            .shared
            .live
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(peer)
            .unwrap_or_default();
        for session in sessions.iter().filter_map(Weak::upgrade) {
            session.close(close::REVOKED, b"revoked");
        }
    }

    /// Stop listening and close every session.
    pub fn shutdown(&self) {
        self.accepting.abort();
        self.endpoint.close(0u32.into(), b"door closed");
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Answer a request that never becomes a session with an HTTP status, and hold the connection until the client
/// has read it and left (or [`LINGER`] passes): dropping it at once would close it under the answer.
async fn turn_back(request: wt::Request, status: wt::http::StatusCode) {
    let connection = request.conn().clone();
    if request.reject(status).await.is_ok() {
        let _left = tokio::time::timeout(LINGER, connection.closed()).await;
    }
    connection.close(0u32.into(), b"");
}

/// Seat a request's hello by its source, ending that source's oldest hello when it already holds its share. A relayed
/// request's source is its flow: QUIC carries any number of connections on one, and the relay counts flows only.
fn seat(shared: &Arc<Shared>, request: &wt::Request) -> Option<Seat<noq::Connection>> {
    let connection = request.conn();
    let from = connection
        .path(noq::PathId::ZERO)
        .and_then(|path| path.remote_address().ok())?;
    let relayed = shared.options.relayed.contains(&from);
    let source = if relayed {
        Source::flow(&from)
    } else {
        from.ip().into()
    };
    let (seat, displaced) = shared.seats.take(source, connection.clone());
    if let Some(displaced) = displaced {
        displaced.close(close::REFUSED.into(), b"displaced");
    }
    // The flow ended while its hello was being seated, so [`Door::flow_ended`] may not have found it.
    if relayed && !shared.options.relayed.contains(&from) {
        connection.close(close::REFUSED.into(), b"relay gone");
    }
    Some(seat)
}

async fn accept_loop(mut server: wt::Server, shared: Arc<Shared>) {
    let turn_backs = Arc::new(Semaphore::new(shared.options.hellos_max.max(1)));
    while let Some(request) = server.accept().await {
        let seat = seat(&shared, &request);
        match Arc::clone(&shared.hellos).try_acquire_owned() {
            Ok(permit) => {
                let shared = Arc::clone(&shared);
                tokio::spawn(async move {
                    shared.arrive(request).await;
                    drop(seat);
                    drop(permit);
                });
            }
            Err(_) => {
                if let Ok(permit) = Arc::clone(&turn_backs).try_acquire_owned() {
                    tokio::spawn(async move {
                        turn_back(request, wt::http::StatusCode::SERVICE_UNAVAILABLE).await;
                        drop(permit);
                    });
                } else {
                    request.conn().close(0u32.into(), b"busy");
                }
            }
        }
    }
}

/// A session the door admitted, waiting for its owner to take it.
struct Admitted(WtSession);

impl Incoming for Admitted {
    fn peer(&self) -> PeerId {
        self.0.peer()
    }

    fn alpn(&self) -> &[u8] {
        self.0 .0.alpn
    }

    fn admit(self: Box<Self>) -> BoxFuture<'static, Result<Box<dyn Session>, OpenError>> {
        Box::pin(std::future::ready(Ok(Box::new(self.0) as Box<dyn Session>)))
    }

    fn refuse(self: Box<Self>, code: u32, reason: &[u8]) {
        self.0.close(code, reason);
    }
}

impl Listener for Door {
    /// The next session the hello admitted. Its [`Incoming::admit`] only hands it over: the door decided already,
    /// before a byte of the protocol was read.
    fn accept(&self) -> BoxFuture<'_, Result<Box<dyn Incoming>, Ended>> {
        Box::pin(async move {
            match self.queue.lock().await.recv().await {
                Some(session) => Ok(Box::new(Admitted(session)) as Box<dyn Incoming>),
                None => Err(Ended {
                    code: None,
                    reason: "the door is shut".to_string(),
                }),
            }
        })
    }
}
