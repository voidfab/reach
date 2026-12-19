//! The native client: a route to one door, pinned by the door's certificate hash.

use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use reach_core::door::{self, proof};
use reach_core::path::{OpenError, PathReport};
use reach_core::session::{BoxFuture, Route, Session};
use reach_core::{alpn, PeerId};
use tokio::runtime::Handle;
use url::Url;
use web_transport_noq as wt;

use crate::session::{ended, open_error, pipe, Inner, WtSession};
use crate::{PATH, ROUTE};

/// Signs a hello's statement with the client's key and returns the proof: the 64-byte Ed25519 signature, or the
/// assertion when the route is [`DoorRoute::proving`] with a passkey. The key stays with whoever made the closure.
pub type Sign = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

/// A route to one WebTransport door.
pub struct DoorRoute {
    url: Url,
    pins: Vec<[u8; 32]>,
    gateway: PeerId,
    peer: PeerId,
    sign: Sign,
    /// The proof's kind in the hello ([`proof`]).
    kind: u8,
    hello_timeout: Duration,
    /// One client endpoint (one UDP socket) for the route's life, made at the first dial.
    client: tokio::sync::Mutex<Option<wt::Client>>,
    /// The last session, held weakly: the route never keeps a session open that its owner dropped.
    last: Mutex<Weak<Inner>>,
}

/// A dial's failure in words that never carry the door's name or address.
fn dial_words(err: &wt::ClientError) -> String {
    match err {
        wt::ClientError::InvalidDnsName(_) => "the door's name does not resolve".to_string(),
        other => other.to_string(),
    }
}

impl DoorRoute {
    /// A route to the door at `url` (`https://<host>:<port>/reach/1`), trusted by the SHA-256 of its certificate:
    /// any of `pins`. `gateway` is the key the pins were vouched for by (the gateway signs the hashes of the
    /// certificates its door serves); a session through this route names it as its far side. `peer` is the
    /// client's own key and `sign` signs with it.
    pub fn new(
        url: &str,
        pins: &[[u8; 32]],
        gateway: PeerId,
        peer: PeerId,
        sign: Sign,
    ) -> Result<Self, OpenError> {
        let bad = |what: &str| OpenError::new(ROUTE, format!("door address: {what}"));
        let raw = url;
        if raw.contains("..") {
            return Err(bad("not the door's path"));
        }
        let url = Url::parse(raw).map_err(|_| bad("not a URL"))?;
        if url.scheme() != "https" {
            return Err(bad("not https"));
        }
        match url.host() {
            None => return Err(bad("no host")),
            Some(url::Host::Ipv4(ip))
                if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() =>
            {
                return Err(bad("unspecified host"));
            }
            Some(url::Host::Ipv6(ip)) if ip.is_unspecified() || ip.is_multicast() => {
                return Err(bad("unspecified host"));
            }
            _ => {}
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(bad("credentials not allowed"));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(bad("query or fragment not allowed"));
        }
        if url.port().is_none_or(|p| p == 0) {
            return Err(bad("no port"));
        }
        if url.path() != PATH {
            return Err(bad("not the door's path"));
        }
        if pins.is_empty() {
            return Err(bad("no certificate pinned"));
        }
        Ok(DoorRoute {
            url,
            pins: pins.to_vec(),
            gateway,
            peer,
            sign,
            kind: proof::ED25519,
            hello_timeout: Duration::from_secs(5),
            client: tokio::sync::Mutex::new(None),
            last: Mutex::new(Weak::new()),
        })
    }

    /// Answer the hello with a proof of `kind` ([`proof`]); `sign` then returns that proof. A
    /// passkey's route names `peer` as the SHA-256 of the passkey's public key and returns an assertion.
    pub fn proving(mut self, kind: u8) -> Self {
        self.kind = kind;
        self
    }

    /// How long the door is given to send its challenge and its verdict.
    pub fn with_hello_timeout(mut self, wait: Duration) -> Self {
        self.hello_timeout = wait;
        self
    }

    async fn client(&self) -> Result<wt::Client, OpenError> {
        let mut client = self.client.lock().await;
        if let Some(client) = client.as_ref() {
            return Ok(client.clone());
        }
        let hashes = self.pins.iter().map(|pin| pin.to_vec()).collect();
        let made = wt::ClientBuilder::new()
            .with_server_certificate_hashes(hashes)
            .map_err(|err| open_error("client", dial_words(&err)))?;
        *client = Some(made.clone());
        Ok(made)
    }

    async fn dial(&self, protocol: &'static [u8], word: &str) -> Result<WtSession, OpenError> {
        let runtime = Handle::try_current().map_err(|_| open_error("dial", "no tokio runtime"))?;
        let client = self.client().await?;
        let session = client
            .connect(self.url.clone())
            .await
            .map_err(|err| open_error("connect", dial_words(&err)))?;
        let hello = async {
            let (send, recv) = session
                .accept_bi()
                .await
                .map_err(|err| open_error("hello", ended(&err)))?;
            let mut pipe = pipe(send, recv);
            let sign = Arc::clone(&self.sign);
            door::knock(
                &mut pipe,
                self.peer,
                word,
                "",
                self.kind,
                |fingerprint| self.pins.contains(fingerprint),
                move |statement| sign(statement),
            )
            .await
            .map_err(|err| open_error("hello", err.as_str()))
        };
        let verdict = tokio::time::timeout(self.hello_timeout, hello)
            .await
            .map_err(|_| open_error("hello", "timed out"))??;
        if !verdict.admitted {
            // Dropping the session closes it, which is what a refusing door waits for.
            return Err(open_error(
                "refused",
                format!("{} (code {})", verdict.reason, verdict.code),
            ));
        }
        Ok(WtSession(Arc::new(Inner {
            session,
            peer: self.gateway,
            alpn: protocol,
            service: String::new(),
            relayed: None,
            runtime,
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
            .map(|inner| WtSession(inner).path())
            .unwrap_or_default()
    }
}
