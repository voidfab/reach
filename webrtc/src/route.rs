//! The native client: a route to one door, pinned by the door's certificate hash.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use reach_core::door::{self, proof};
use reach_core::hex::hex;
use reach_core::path::{OpenError, PathReport};
use reach_core::session::{BoxFuture, Route, Session};
use reach_core::{alpn, close, PeerId};
use ring::rand::{SecureRandom, SystemRandom};
use str0m::IceCreds;
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use crate::cert::Cert;
use crate::engine::{self, Conn, Io};
use crate::mux::Link;
use crate::session::{open_error, Inner, RtcSession};
use crate::ROUTE;

/// Signs a hello's statement with the client's key and returns the proof: the 64-byte Ed25519 signature, or the
/// assertion when the route is [`DoorRoute::proving`] with a passkey. The key stays with whoever made the closure.
pub type Sign = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A route to one WebRTC door.
pub struct DoorRoute {
    door: SocketAddr,
    pins: Vec<[u8; 32]>,
    gateway: PeerId,
    peer: PeerId,
    sign: Sign,
    /// The proof's kind in the hello ([`proof`]).
    kind: u8,
    /// This client's DTLS certificate, one for the route's life. The door reads nothing from it.
    cert: Cert,
    hello_timeout: Duration,
    /// The last session, held weakly: the route never keeps a session open that its owner dropped.
    last: Mutex<Weak<Inner>>,
}

/// A fresh ICE name or password: `bytes` random bytes as hex.
fn ice_word(bytes: usize) -> Option<String> {
    let mut raw = vec![0u8; bytes];
    SystemRandom::new().fill(&mut raw).ok()?;
    Some(hex(&raw))
}

impl DoorRoute {
    /// A route to the door at `door` (its UDP address), trusted by the SHA-256 of its certificate: any of `pins`.
    /// `gateway` is the key the pins were vouched for by; a session through this route names it as its far side.
    /// `peer` is the client's own key and `sign` signs with it.
    pub fn new(
        door: SocketAddr,
        pins: &[[u8; 32]],
        gateway: PeerId,
        peer: PeerId,
        sign: Sign,
    ) -> Result<Self, OpenError> {
        let bad = |what: &str| OpenError::new(ROUTE, format!("door address: {what}"));
        if door.port() == 0
            || door.ip().is_unspecified()
            || door.ip().is_multicast()
            || matches!(door.ip(), std::net::IpAddr::V4(v4) if v4.is_broadcast())
        {
            return Err(bad("not an address to dial"));
        }
        if pins.is_empty() {
            return Err(bad("no certificate pinned"));
        }
        Ok(DoorRoute {
            door,
            pins: pins.to_vec(),
            gateway,
            peer,
            sign,
            kind: proof::ED25519,
            cert: Cert::generate().ok_or_else(|| open_error("client", "no certificate"))?,
            hello_timeout: Duration::from_secs(5),
            last: Mutex::new(Weak::new()),
        })
    }

    /// Answer the hello with a proof of `kind` ([`proof`]); `sign` then returns that proof. A
    /// passkey's route names `peer` as the SHA-256 of the passkey's public key and returns an assertion.
    pub fn proving(mut self, kind: u8) -> Self {
        self.kind = kind;
        self
    }

    /// How long the door is given, from the first packet to its verdict.
    pub fn with_hello_timeout(mut self, wait: Duration) -> Self {
        self.hello_timeout = wait;
        self
    }

    /// One connection: its own socket and its own packet loop, which ends with it.
    async fn link(&self) -> Result<Arc<Link>, OpenError> {
        let any: SocketAddr = if self.door.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(any)
            .await
            .map_err(|err| open_error("socket", err.kind()))?;
        let io = Io::new(socket).map_err(|err| open_error("socket", err.kind()))?;
        let wake = Arc::new(Notify::new());
        let (link, queued) = Link::new(false, Arc::clone(&wake));
        let creds = ice_word(4)
            .zip(ice_word(16))
            .map(|(ufrag, pass)| IceCreds { ufrag, pass })
            .ok_or_else(|| open_error("client", "no randomness"))?;
        let conn = Conn::client(
            self.cert.dtls(),
            creds,
            io.nominal(self.door),
            self.door,
            self.pins.clone(),
            Arc::clone(&link),
            queued,
            Instant::now(),
        )
        .ok_or_else(|| open_error("client", "not started"))?;
        tokio::spawn(engine::run(io, vec![conn], wake, None));
        Ok(link)
    }

    async fn dial(&self, protocol: &'static [u8], word: &str) -> Result<RtcSession, OpenError> {
        let link = self.link().await?;
        let hello = async {
            link.ready()
                .await
                .map_err(|ended| open_error("connect", ended.reason))?;
            let stream = link
                .accept(false)
                .await
                .map_err(|ended| open_error("hello", ended.reason))?;
            let mut pipe = link.pipe(stream);
            let sign = Arc::clone(&self.sign);
            let shown = link.fingerprint();
            door::knock(
                &mut pipe,
                self.peer,
                word,
                "",
                self.kind,
                // The certificate the door names is one this client pinned, and the one the handshake showed.
                |named| self.pins.contains(named) && shown == Some(*named),
                move |statement| sign(statement),
            )
            .await
            .map_err(|err| open_error("hello", err.as_str()))
        };
        let verdict = match tokio::time::timeout(self.hello_timeout, hello).await {
            Ok(Ok(verdict)) => verdict,
            Ok(Err(err)) => {
                link.close(close::DONE, b"");
                return Err(err);
            }
            Err(_) => {
                link.close(close::DONE, b"");
                return Err(open_error("connect", "timed out"));
            }
        };
        if !verdict.admitted {
            // Closing the session is what a refusing door waits for.
            link.close(close::DONE, b"");
            return Err(open_error(
                "refused",
                format!("{} (code {})", verdict.reason, verdict.code),
            ));
        }
        Ok(RtcSession(Arc::new(Inner {
            link,
            peer: self.gateway,
            alpn: protocol,
            service: String::new(),
            relayed: None,
        })))
    }
}

impl Route for DoorRoute {
    fn kind(&self) -> &'static str {
        ROUTE
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move {
            let word =
                alpn::word_of(alpn).ok_or_else(|| open_error("connect", "not a protocol"))?;
            let protocol =
                alpn::of_word(word).ok_or_else(|| open_error("connect", "not a protocol"))?;
            let session = self.dial(protocol, word).await?;
            *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(&session.0);
            Ok(Box::new(session) as Box<dyn Session>)
        })
    }

    fn path(&self) -> PathReport {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade()
            .map(|inner| RtcSession(inner).path())
            .unwrap_or_default()
    }
}
