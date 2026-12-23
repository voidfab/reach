//! The listening side: data channels in, the door hello, admitted sessions out.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use reach_core::door::{self, Admit, Answer, Challenge, Verdict, NONCE_BYTES};
use reach_core::door_relay::plain;
use reach_core::door_rtc;
use reach_core::door_seats::{self, Seats, Source};
use reach_core::path::OpenError;
use reach_core::session::{BoxFuture, Ended, Incoming, Listener, Pipe, Session};
use reach_core::{close, PeerId};
use ring::rand::{SecureRandom, SystemRandom};
use str0m::ice::StunMessage;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::cert::Cert;
use crate::crypto;
use crate::engine::{self, Conn, Io, Newcomers};
use crate::mux::Link;
use crate::session::{open_error, Inner, RtcSession};

/// How long a refused client is given to read its verdict and leave before the door closes the session itself.
const LINGER: Duration = Duration::from_secs(2);

/// What a door serves and how patient it is.
#[derive(Debug, Clone)]
pub struct DoorOptions {
    /// The protocols served ([`reach_core::alpn`]). Any other is refused, whatever the key's row grants.
    pub alpns: Vec<&'static [u8]>,
    /// From a client's first packet to its answer. A client that says nothing is dropped then.
    pub hello_timeout: Duration,
    /// How many hellos may be in flight at once. A first packet over it is not answered: the client's ICE tries
    /// again, and there is no way to say "busy" before a connection exists.
    pub hellos_max: usize,
    /// How many of those one source address may hold. A source's next first packet past it ends its
    /// own oldest hello, so one sender's knocks crowd only itself. A relayed flow is a source of its own.
    pub hellos_per_source: usize,
    /// From a client's first packet to its DTLS and data channel being up. A knock from an address
    /// that never shakes hands (a forged source cannot) gives its hello up then, whatever `hello_timeout` allows.
    pub ready_timeout: Duration,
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
            ready_timeout: Duration::from_secs(5),
            relayed: reach_core::door_relay::Relayed::default(),
        }
    }
}

struct Shared {
    admit: Arc<dyn Admit>,
    options: DoorOptions,
    /// The certificate served to new connections; replaced by [`Door::rotate`].
    cert: Mutex<Cert>,
    random: SystemRandom,
    hellos: Arc<Semaphore>,
    /// The pending hellos by source, each with its link so a displaced one can be ended.
    seats: Arc<Seats<Arc<Link>>>,
    queue: mpsc::UnboundedSender<RtcSession>,
    admitted: AtomicU64,
    /// The live sessions of each key, so revoking a key closes them.
    live: Mutex<HashMap<PeerId, Vec<Weak<Inner>>>>,
    wake: Arc<Notify>,
}

impl Shared {
    fn cert(&self) -> Cert {
        self.cert
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn decide(&self, challenge: &Challenge, answer: &Answer) -> Result<&'static [u8], Verdict> {
        door::decide(self.admit.as_ref(), &self.options.alpns, challenge, answer)
    }

    /// One arrival, from its first packet to the listener's queue or a closed connection.
    async fn hello(
        self: Arc<Self>,
        link: Arc<Link>,
        fingerprint: [u8; 32],
        relayed: Option<SocketAddr>,
    ) {
        let mut nonce = [0u8; NONCE_BYTES];
        if self.random.fill(&mut nonce).is_err() {
            link.close(close::REFUSED, b"no nonce");
            return;
        }
        let challenge = Challenge { nonce, fingerprint };
        // A knock that never shakes hands gives its hello up soon, not at the end of a passkey's long wait.
        match tokio::time::timeout(self.options.ready_timeout, link.ready()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                link.close(close::REFUSED, b"lost");
                return;
            }
            Err(_) => {
                link.close(close::REFUSED, b"no handshake");
                return;
            }
        }
        let asked = tokio::time::timeout(self.options.hello_timeout, async {
            // The door opens the hello's stream and writes first, as on every door.
            let mut pipe = link.pipe(link.open(false).ok()?);
            let answer = door::offer(&mut pipe, &challenge).await;
            Some((pipe, answer))
        })
        .await;
        let (mut pipe, answer) = match asked {
            Ok(Some((pipe, Ok(answer)))) => (pipe, answer),
            Ok(Some((_pipe, Err(err)))) => {
                link.close(close::REFUSED, err.as_str().as_bytes());
                return;
            }
            Ok(None) => {
                link.close(close::REFUSED, b"lost");
                return;
            }
            Err(_) => {
                link.close(close::REFUSED, b"hello timed out");
                return;
            }
        };
        let protocol = match self.decide(&challenge, &answer) {
            Ok(protocol) => protocol,
            Err(verdict) => {
                turn_away(&link, &mut pipe, &verdict).await;
                return;
            }
        };
        // From here the client may open streams: it does so as soon as it has read the verdict.
        link.admit();
        if door::rule(&mut pipe, &Verdict::admitted()).await.is_err() {
            link.close(close::REFUSED, b"hello cut");
            return;
        }
        let inner = Arc::new(Inner {
            link,
            peer: answer.peer,
            alpn: protocol,
            service: answer.service.clone(),
            relayed,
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
        // The listener was dropped: nobody will take the session, so it ends here.
        if let Err(mpsc::error::SendError(unserved)) = self.queue.send(RtcSession(inner)) {
            unserved.0.close(close::REFUSED, b"not served");
        }
    }
}

/// Send a refusal, give the client a moment to read it and leave, then close.
async fn turn_away(link: &Link, pipe: &mut Pipe, verdict: &Verdict) {
    if door::rule(pipe, verdict).await.is_ok() {
        let _left = tokio::time::timeout(LINGER, link.closed()).await;
    }
    link.close(verdict.code, verdict.reason.as_bytes());
}

/// What the packet loop asks when a packet belongs to no connection.
struct Knocks(Arc<Shared>);

impl Newcomers for Knocks {
    /// A connection for a first ICE check that names this door and carries its password's integrity. Anything
    /// else is dropped unanswered.
    fn arrive(
        &self,
        packet: &[u8],
        from: SocketAddr,
        local: SocketAddr,
        now: Instant,
    ) -> Option<Conn> {
        if from.port() == 0
            || from.ip().is_unspecified()
            || from.ip().is_multicast()
            || matches!(from.ip(), std::net::IpAddr::V4(v4) if v4.is_broadcast())
        {
            return None;
        }
        let stun = StunMessage::parse(packet).ok()?;
        let (door, client) = stun.split_username()?;
        if !stun.is_binding_request()
            || door != door_rtc::ICE_UFRAG
            || client.is_empty()
            || client.len() > 64
            || !client.bytes().all(|b| b.is_ascii_graphic())
            || !stun.verify(door_rtc::ICE_PWD.as_bytes(), crypto::sha1_hmac)
        {
            return None;
        }
        // A first packet from a relayed flow's address is a session through a relay.
        let relayed = Some(from).filter(|from| self.0.options.relayed.contains(from));
        let cert = self.0.cert();
        let (link, queued) = Link::new(true, Arc::clone(&self.0.wake));
        // A source past its share ends its own oldest hello first, so its newest knock finds a permit. A relayed knock's
        // source is its flow: each client name is a connection of its own, and the relay counts flows only.
        let source = relayed.map_or_else(|| from.ip().into(), |from| Source::flow(&from));
        let (seat, displaced) = self.0.seats.take(source, Arc::clone(&link));
        if let Some(displaced) = displaced {
            displaced.close(close::REFUSED, b"displaced");
        }
        // The flow ended while its hello was being seated, so [`Door::flow_ended`] may not have found it.
        if relayed.is_some_and(|from| !self.0.options.relayed.contains(&from)) {
            return None;
        }
        let permit: OwnedSemaphorePermit = Arc::clone(&self.0.hellos).try_acquire_owned().ok()?;
        let fingerprint = cert.fingerprint();
        link.note_fingerprint(fingerprint);
        let conn = Conn::door(&cert.dtls(), local, client, Arc::clone(&link), queued, now)?;
        let shared = Arc::clone(&self.0);
        tokio::spawn(async move {
            shared.hello(link, fingerprint, relayed).await;
            drop(seat);
            drop(permit);
        });
        Some(conn)
    }
}

/// A WebRTC door: listening, with the hello in front of every session.
pub struct Door {
    shared: Arc<Shared>,
    bound: SocketAddr,
    queue: tokio::sync::Mutex<mpsc::UnboundedReceiver<RtcSession>>,
    running: JoinHandle<()>,
}

/// Whether the stack can serve `cert`: a key it cannot read fails here, at bind, and not at a client's first packet.
fn serves(cert: &Cert) -> bool {
    let local: SocketAddr = ([127, 0, 0, 1], 9).into();
    catch_unwind(AssertUnwindSafe(|| {
        let (link, queued) = Link::new(true, Arc::new(Notify::new()));
        Conn::door(&cert.dtls(), local, "check", link, queued, Instant::now()).is_some()
    }))
    .unwrap_or(false)
}

impl Door {
    /// Listen on `addr` (UDP) with `cert`, serving `options.alpns` to whoever `admit` admits. Called inside a
    /// tokio runtime, which the door's tasks then run on.
    pub fn bind(
        addr: SocketAddr,
        cert: &Cert,
        admit: Arc<dyn Admit>,
        options: DoorOptions,
    ) -> Result<Self, OpenError> {
        if !serves(cert) {
            return Err(open_error(
                "certificate",
                "not a certificate this door can serve",
            ));
        }
        let socket =
            std::net::UdpSocket::bind(addr).map_err(|err| open_error("bind", err.kind()))?;
        socket
            .set_nonblocking(true)
            .map_err(|err| open_error("bind", err.kind()))?;
        let socket =
            UdpSocket::from_std(socket).map_err(|_| open_error("bind", "no tokio runtime"))?;
        let local = socket
            .local_addr()
            .map_err(|err| open_error("bind", err.kind()))?;
        let io = Io::new(socket).map_err(|err| open_error("bind", err.kind()))?;
        let (queue, taken) = mpsc::unbounded_channel();
        let wake = Arc::new(Notify::new());
        let shared = Arc::new(Shared {
            admit,
            hellos: Arc::new(Semaphore::new(options.hellos_max)),
            seats: Seats::new(options.hellos_per_source),
            options,
            cert: Mutex::new(cert.clone()),
            random: SystemRandom::new(),
            queue,
            admitted: AtomicU64::new(0),
            live: Mutex::new(HashMap::new()),
            wake: Arc::clone(&wake),
        });
        let knocks: Arc<dyn Newcomers> = Arc::new(Knocks(Arc::clone(&shared)));
        let running = tokio::spawn(engine::run(io, Vec::new(), wake, Some(knocks)));
        Ok(Door {
            shared,
            bound: local,
            queue: tokio::sync::Mutex::new(taken),
            running,
        })
    }

    /// The address the door is bound to (its port, when it was bound to port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.bound
    }

    /// The SHA-256 of the certificate the door serves: what a client pins.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.shared.cert().fingerprint()
    }

    /// Serve `cert` to every connection from now on. Sessions already open stay open: their certificate was
    /// checked when they were made.
    pub fn rotate(&self, cert: &Cert) -> Result<(), OpenError> {
        if !serves(cert) {
            return Err(open_error(
                "certificate",
                "not a certificate this door can serve",
            ));
        }
        *self
            .shared
            .cert
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = cert.clone();
        Ok(())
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

    /// Ask [`Admit`] again about every live session and close with `REVOKED` each one it no longer admits. The
    /// caller runs this after its paired list changed. A session that came through a relay whose
    /// flow is gone has no path left, and is closed with `REFUSED`. Returns how many sessions were closed.
    pub fn recheck(&self) -> usize {
        let mut closed = 0;
        for session in self.live() {
            let refused = || {
                self.shared
                    .admit
                    .admit(&session.peer, session.alpn, &session.service)
                    .refusal()
                    .is_some()
            };
            let stranded = session
                .relayed
                .is_some_and(|from| !self.shared.options.relayed.contains(&from));
            if session.link.ended().is_none() && refused() {
                session.close(close::REVOKED, b"revoked");
                closed += 1;
            } else if session.link.ended().is_none() && stranded {
                session.close(close::REFUSED, b"relay gone");
                closed += 1;
            }
        }
        closed
    }

    /// The relayed flow whose local address was `from` ended: close with `REFUSED` the sessions it carried, which have
    /// no path left, and the hellos it left unfinished. Asks [`Admit`] nothing, so a flow's end costs no other session
    /// anything. Returns how many sessions were closed.
    pub fn flow_ended(&self, from: &SocketAddr) -> usize {
        let mut closed = 0;
        for session in self.live() {
            let carried = session.relayed.is_some_and(|at| plain(&at) == plain(from));
            if carried && session.link.ended().is_none() {
                session.close(close::REFUSED, b"relay gone");
                closed += 1;
            }
        }
        for hello in self.shared.seats.clear(Source::flow(from)) {
            hello.close(close::REFUSED, b"relay gone");
        }
        closed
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

    /// Stop listening and drop every session.
    pub fn shutdown(&self) {
        for session in self.live() {
            session.close(close::DONE, b"door closed");
        }
        self.running.abort();
    }
}

impl Drop for Door {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// A session the door admitted, waiting for its owner to take it.
struct Admitted(RtcSession);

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
