//! The one crate a reach client links.
//!
//! A client registers the routes it can use ([`Routes`]) and calls [`connect`]: the staggered route race
//! over them, where a route has won only when the protocol's own first exchange succeeded on it (an
//! opened session decides nothing; the hello does). [`backoff`] is the one reconnect policy for a client that
//! redials. [`connect_remembered`] is the same for a client that remembers which route won last on the network it
//! is on: that route is dialed alone, and the race runs only when it fails.
//!
//! Which carriers a client can use is its own feature list:
//!
//! - `iroh`: [`iroh`], the paired client over iroh (pairing, the record, the dial and its recovery), and
//!   `iroh::HopRoute`, the route through a forwarder, registered after the paired route.
//! - `voice`: [`voice`], `vulpine/voice/1` for a client.
//! - `dnssd`: [`dnssd`], discovery over DNS-SD on the local network.
//!
//! [`discover`] runs the discoveries a client registers and hands what they find for its gateway to the routes.
//! What is found is a place to dial, never trust: a route keeps a hint only as one more thing to
//! try, and its dial still proves the gateway's key.
//!
//! With no feature this crate links `reach_core` alone: no network crate and no async runtime. It never spawns a
//! task or a thread; a caller gives it a [`Sleep`] for the race's staggers.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use reach_core::session::{BoxFuture, Browse, Discovery, Found, Hint, Route, Session};
pub use reach_core::{alpn, close, OpenError, PathReport, PeerId};
/// The wake relay's words. [`wake_bind`] is a phone's registration with the relay (the
/// `prove` and `bind` messages and the exact bytes its key signs); [`wake`] is the gateway's ask, and its `verify` the
/// one signature check (with the `iroh` adapter linked).
pub use reach_core::{wake, wake_bind};

pub mod backoff;
mod race;

/// The paired client over iroh (feature `iroh`): the adapter's client side.
#[cfg(feature = "iroh")]
pub use reach_iroh::client as iroh;
/// `vulpine/voice/1` for a client (feature `voice`). The protocol is written against [`Session`];
/// its code still lives in the iroh adapter's crate.
#[cfg(feature = "voice")]
pub use reach_iroh::voice;

/// Discovery over DNS-SD (feature `dnssd`): the record a gateway advertises and the browse that lists it.
#[cfg(feature = "dnssd")]
pub use reach_dnssd as dnssd;

/// How the race waits out a stagger: the caller's timer (`tokio::time::sleep`, or a thread in a test).
pub trait Sleep: Send + Sync {
    fn sleep(&self, wait: Duration) -> BoxFuture<'static, ()>;
}

/// The routes a client can use, best first.
#[derive(Default, Clone)]
pub struct Routes {
    list: Vec<(Arc<dyn Route>, Option<Duration>)>,
}

impl Routes {
    pub fn new() -> Self {
        Routes::default()
    }

    /// One route.
    pub fn single(route: Arc<dyn Route>) -> Self {
        Routes::new().with(route)
    }

    /// Add a route that waits for every route before it to fail.
    #[must_use]
    pub fn with(mut self, route: Arc<dyn Route>) -> Self {
        self.list.push((route, None));
        self
    }

    /// Add a route that joins the race `after` it began (the race's stagger), or as soon as every route before
    /// it has failed.
    #[must_use]
    pub fn with_after(mut self, route: Arc<dyn Route>, after: Duration) -> Self {
        self.list.push((route, Some(after)));
        self
    }

    pub fn len(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// The routes' words in order.
    pub fn kinds(&self) -> Vec<&'static str> {
        self.list.iter().map(|(route, _)| route.kind()).collect()
    }

    /// Offer a found hint to the routes that carry its word ([`Route::hint`]). True when one kept it.
    pub fn hint(&self, hint: &Hint) -> bool {
        self.list
            .iter()
            .filter(|(route, _)| route.kind() == hint.route)
            .fold(false, |kept, (route, _)| route.hint(hint) || kept)
    }
}

/// Run `discoveries` and hand the routes every hint found for the gateway whose key has the public tag `tag`
/// ([`PeerId::tag`]). Returns how many hints a route kept.
///
/// Every browse is started at once and each is read to its end, so this takes as long as the longest browse
/// window: call it beside a dial or before a redial, never on a turn. A gateway found under another tag is
/// skipped. The tag is not proof (a record is unsigned): a kept hint only names an address to try, and the dial
/// proves the key.
pub async fn discover(routes: &Routes, discoveries: &[Arc<dyn Discovery>], tag: &str) -> usize {
    let mut browsing: Vec<Box<dyn Browse>> = discoveries.iter().map(|d| d.browse()).collect();
    let mut kept = 0;
    for browse in &mut browsing {
        while let Some(found) = browse.next().await {
            if found.tag == tag {
                kept += found.hints.iter().filter(|hint| routes.hint(hint)).count();
            }
        }
    }
    kept
}

/// Everything `discoveries` find, whichever gateway it is for: what a client hands a route that looks for a device
/// other than its gateway (`iroh::HopRoute::found` matches it against the forwarders the client
/// kept). Every browse is read to its end, as in [`discover`]. What is found is a place to dial, never trust.
pub async fn browse(discoveries: &[Arc<dyn Discovery>]) -> Vec<Found> {
    let mut browsing: Vec<Box<dyn Browse>> = discoveries.iter().map(|d| d.browse()).collect();
    let mut found = Vec::new();
    for browse in &mut browsing {
        while let Some(one) = browse.next().await {
            found.push(one);
        }
    }
    found
}

/// What a failed proof says about the session's route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tried<E> {
    /// The exchange failed on this session; the route may have something else to try ([`Route::again`]).
    Again(E),
    /// The gateway answered and refused. No other route would be answered differently (one authority),
    /// so the race ends here.
    Final(E),
}

/// The route that won, with what its proof returned.
pub struct Won<T> {
    pub value: T,
    pub route: Arc<dyn Route>,
    /// The route's place in the list.
    pub index: usize,
    /// From this route's first dial to its proof.
    pub took: Duration,
    /// True when this was the remembered route, dialed alone ([`connect_remembered`]): no other route was dialed.
    pub alone: bool,
}

/// Why no route won: the last failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Lost<E> {
    /// No route was registered.
    NoRoute,
    /// The last route could not open a session.
    Open(OpenError),
    /// The last route's proof failed, or a proof was [`Tried::Final`].
    Proof(E),
}

enum Down<E> {
    Final(E),
    Lost(Lost<E>),
}

/// One route's leg: dial, prove, and dial again for as long as the route says it has something else to try.
async fn leg<T, E, P, Fut>(route: &Arc<dyn Route>, alpn: &[u8], prove: &P) -> Result<T, Down<E>>
where
    P: Fn(Box<dyn Session>, Arc<dyn Route>) -> Fut,
    Fut: Future<Output = Result<T, Tried<E>>>,
{
    loop {
        let failure = match route.connect(alpn).await {
            Ok(session) => match prove(session, Arc::clone(route)).await {
                Ok(value) => return Ok(value),
                Err(Tried::Final(error)) => return Err(Down::Final(error)),
                Err(Tried::Again(error)) => Lost::Proof(error),
            },
            Err(open) => Lost::Open(open),
        };
        if !route.again() {
            return Err(Down::Lost(failure));
        }
    }
}

/// Open a session for `alpn` on the best route that works.
///
/// Each route is dialed in the order and at the staggers [`Routes`] gives, and `prove` runs the protocol's first
/// exchange on each session that opens. The first route whose proof returns `Ok` wins; every other dial and session
/// is dropped. A proof that fails with [`Tried::Again`] sends the route round again while [`Route::again`] says it
/// has something else to try; [`Tried::Final`] ends the race. With every route down, the last failure.
///
/// The future borrows everything and spawns nothing: dropping it abandons the race.
pub async fn connect<T, E, P, Fut>(
    routes: &Routes,
    alpn: &[u8],
    sleep: &dyn Sleep,
    prove: P,
) -> Result<Won<T>, Lost<E>>
where
    P: Fn(Box<dyn Session>, Arc<dyn Route>) -> Fut,
    Fut: Future<Output = Result<T, Tried<E>>>,
{
    raced(routes, None, alpn, sleep, &prove).await
}

/// [`connect`] for a client that remembers which route won last on the network it is on.
///
/// `last` is that route's word. The route that carries it is dialed alone, with its own retries
/// ([`Route::again`]); no other route is dialed while it is tried, so a client sends what one route sends and no
/// more. When it wins, [`Won::alone`] is true. When it fails, the race runs over the other routes in their order,
/// and the remembered route is not dialed a second time: a wrong memory costs one failed dial in time and nothing
/// in attempts. A [`Tried::Final`] refusal on it ends the connect as it ends a race.
///
/// With `last` `None`, or a word no registered route carries, this is [`connect`].
///
/// The caller owns the memory: it keeps the winner's word after an `Ok` and forgets after an `Err`.
pub async fn connect_remembered<T, E, P, Fut>(
    routes: &Routes,
    last: Option<&str>,
    alpn: &[u8],
    sleep: &dyn Sleep,
    prove: P,
) -> Result<Won<T>, Lost<E>>
where
    P: Fn(Box<dyn Session>, Arc<dyn Route>) -> Fut,
    Fut: Future<Output = Result<T, Tried<E>>>,
{
    let Some(at) = last.and_then(|word| routes.list.iter().position(|(r, _)| r.kind() == word))
    else {
        return raced(routes, None, alpn, sleep, &prove).await;
    };
    let began = Instant::now();
    let route = &routes.list[at].0;
    let lost = match leg(route, alpn, &prove).await {
        Ok(value) => {
            return Ok(Won {
                value,
                route: Arc::clone(route),
                index: at,
                took: began.elapsed(),
                alone: true,
            })
        }
        Err(Down::Final(error)) => return Err(Lost::Proof(error)),
        Err(Down::Lost(lost)) => lost,
    };
    // The remembered route is down: the race runs over the others, and it is not dialed a second time.
    if routes.len() == 1 {
        return Err(lost);
    }
    raced(routes, Some(at), alpn, sleep, &prove).await
}

/// The race over `routes` without the route at `skip`.
async fn raced<T, E, P, Fut>(
    routes: &Routes,
    skip: Option<usize>,
    alpn: &[u8],
    sleep: &dyn Sleep,
    prove: &P,
) -> Result<Won<T>, Lost<E>>
where
    P: Fn(Box<dyn Session>, Arc<dyn Route>) -> Fut,
    Fut: Future<Output = Result<T, Tried<E>>>,
{
    let order: Vec<usize> = (0..routes.list.len())
        .filter(|at| Some(*at) != skip)
        .collect();
    let after: Vec<Option<Duration>> = order.iter().map(|at| routes.list[*at].1).collect();
    let raced = race::race(
        &after,
        sleep,
        |at| leg(&routes.list[order[at]].0, alpn, prove),
        |down| matches!(down, Down::Final(_)),
    )
    .await;
    match raced {
        Ok((at, value, took)) => Ok(Won {
            value,
            route: Arc::clone(&routes.list[order[at]].0),
            index: order[at],
            took,
            alone: false,
        }),
        Err(mut down) => match down.pop() {
            None => Err(Lost::NoRoute),
            Some((_, Down::Final(error))) => Err(Lost::Proof(error)),
            Some((_, Down::Lost(lost))) => Err(lost),
        },
    }
}
