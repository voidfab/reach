//! The four seams as traits (feature `session`): what an adapter implements and a protocol is
//! written against.
//!
//! - [`Route`]: a way to reach one gateway and get a [`Session`].
//! - [`Session`]: one authenticated connection for one protocol: streams, datagrams where the carrier has them,
//!   the key it proved and the path it is on.
//! - [`Listener`]: the accepting side. It hands out an [`Incoming`] that names the key and the protocol, so the
//!   accept rule ([`crate::accept`]) runs before a byte of the protocol is read.
//! - [`Discovery`]: finding a gateway before a session exists. What it finds is a dial hint, never trust.
//!
//! The traits are object-safe and name no async runtime: an async method returns a [`BoxFuture`]. That is one
//! allocation per call, which is nothing for `connect` or `open_bi` and is why [`Session::send_datagram`], the
//! per-frame call, is not async at all.
//!
//! Two things implement them today: the iroh adapter (`reach_iroh`) and the in-memory carrier of `reach_kit`.
//! The conformance rules an implementation must pass are `reach_kit`'s.

use std::fmt;
use std::future::Future;
use std::pin::Pin;

pub use bytes::Bytes;

use crate::path::{OpenError, PathReport};
use crate::PeerId;

/// A boxed, sendable future: how these traits spell an async method without naming a runtime.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// How a session, a stream or a listener ended, as far as its carrier can tell.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ended {
    /// The application close code ([`crate::close`]); None when the carrier dropped without one.
    pub code: Option<u32>,
    /// The carrier's own words, one line; may be empty. Never a key or an address.
    pub reason: String,
}

impl fmt::Display for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.code {
            Some(code) => write!(f, "ended (code {code}): {}", self.reason),
            None => write!(f, "ended: {}", self.reason),
        }
    }
}

impl std::error::Error for Ended {}

/// What a session's carrier can do beyond reliable streams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Caps {
    /// The largest datagram payload in bytes; None for a carrier with no datagrams (a tunnel, a stream-only route).
    /// A protocol that wants datagrams reads this and takes its stream fallback when it is None.
    pub datagram_max: Option<usize>,
}

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramError {
    /// The carrier has no datagrams ([`Caps::datagram_max`] is None).
    Unsupported,
    /// The payload is larger than [`Caps::datagram_max`]. It is refused whole, never truncated.
    TooLarge,
    /// The session is closed.
    Closed,
}

impl fmt::Display for DatagramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DatagramError::Unsupported => "this carrier has no datagrams",
            DatagramError::TooLarge => "the datagram is larger than the carrier carries",
            DatagramError::Closed => "the session is closed",
        })
    }
}

impl std::error::Error for DatagramError {}

/// The sending half of one reliable, ordered stream.
pub trait SendPipe: Send {
    /// Write all of `bytes`, or say how the stream ended.
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>>;
    /// No more bytes: the far side reads to the end.
    fn finish(&mut self) -> Result<(), Ended>;
    /// Abandon the stream with an application code.
    fn reset(&mut self, code: u32);
}

/// The receiving half of one reliable, ordered stream.
pub trait RecvPipe: Send {
    /// Read some bytes into `buf`: how many, or None at the stream's end.
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>>;
    /// Tell the far side to stop sending, with an application code.
    fn stop(&mut self, code: u32);
}

/// Fill `buf` from `recv`. `Ok(false)`: the stream ended cleanly before the first byte. An end or a failure after
/// the first byte is an error, as is a failure before it.
pub async fn read_exact(recv: &mut dyn RecvPipe, buf: &mut [u8]) -> Result<bool, Ended> {
    let mut filled = 0;
    while filled < buf.len() {
        match recv.read(&mut buf[filled..]).await? {
            Some(n) if n > 0 => filled += n,
            _ if filled == 0 => return Ok(false),
            _ => {
                return Err(Ended {
                    code: None,
                    reason: "the stream ended inside a read".to_string(),
                })
            }
        }
    }
    Ok(true)
}

/// One open bidirectional stream.
pub struct Pipe {
    pub send: Box<dyn SendPipe>,
    pub recv: Box<dyn RecvPipe>,
}

/// One authenticated connection for one protocol.
pub trait Session: Send + Sync {
    /// The key the far side proved (by the carrier's handshake, or by a door's signed challenge).
    fn peer(&self) -> PeerId;
    /// The protocol this session carries ([`crate::alpn`]).
    fn alpn(&self) -> &[u8];
    fn caps(&self) -> Caps;
    /// Open a stream toward the far side.
    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>>;
    /// Wait for a stream the far side opens. A carrier may surface a stream only once its opener has written to it
    /// (QUIC does), so a protocol's opener writes first.
    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>>;
    /// Open a stream that only this side writes.
    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>>;
    /// Wait for a stream that only the far side writes. As with [`Session::accept_bi`], a carrier may surface it
    /// only once its opener has written.
    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>>;
    /// Send one unreliable datagram. Not async: this is the per-frame call.
    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError>;
    /// Wait for the next datagram.
    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>>;
    /// The path the session is on now.
    fn path(&self) -> PathReport;
    /// A count that advances whenever the carrier hears anything from the far side, its keep-alives included; None
    /// for a carrier that cannot tell. A protocol reads it to notice a peer that went silent without a goodbye.
    fn heard(&self) -> Option<u64> {
        None
    }
    /// Close the session with an application code ([`crate::close`]).
    fn close(&self, code: u32, reason: &[u8]);
    /// How the session ended, if it has; None while it is open. The same answer [`Session::closed`] resolves to,
    /// without waiting.
    fn ended(&self) -> Option<Ended>;
    /// Resolves when the session has ended, by either side.
    fn closed(&self) -> BoxFuture<'_, Ended>;
    /// The adapter's own session type, for adapter code that is handed its session back through this seam (the
    /// iroh adapter reads its connection's counters to give a dial that hears nothing up early). None by default,
    /// and a protocol never needs it: everything a protocol may rely on is in the methods above.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        None
    }
}

/// A way to reach one gateway.
pub trait Route: Send + Sync {
    /// The word this route is registered and configured by ([`crate::path::route`]).
    fn kind(&self) -> &'static str;
    /// Open a session for the protocol `alpn`.
    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>>;
    /// The path the last session took.
    fn path(&self) -> PathReport {
        PathReport::default()
    }
    /// The last `connect` failed, or the session it opened could not be used (the protocol's first exchange went
    /// unanswered). True when the route has something else to try now (another address, a fresh socket): the
    /// caller then calls `connect` again. A route bounds its own retries; the default has nothing else to try.
    fn again(&self) -> bool {
        false
    }
    /// A discovery found somewhere to dial (a [`Hint`] carrying this route's word). True when the route kept it.
    /// A kept hint is one more thing to try ([`Route::again`]) once what the record names has failed. It never
    /// replaces the record and it is never trust: the dial still proves the key. The default keeps nothing.
    fn hint(&self, _hint: &Hint) -> bool {
        false
    }
}

/// A session that arrived and is not admitted yet: the listener has proved the key and knows the protocol, and
/// nothing of the protocol has been read.
pub trait Incoming: Send {
    fn peer(&self) -> PeerId;
    fn alpn(&self) -> &[u8];
    /// Admit it.
    fn admit(self: Box<Self>) -> BoxFuture<'static, Result<Box<dyn Session>, OpenError>>;
    /// Refuse it with an application code ([`crate::accept::Admission::refusal`]).
    fn refuse(self: Box<Self>, code: u32, reason: &[u8]);
}

/// The accepting side of a carrier or a door.
pub trait Listener: Send + Sync {
    /// Wait for the next arrival.
    fn accept(&self) -> BoxFuture<'_, Result<Box<dyn Incoming>, Ended>>;
}

/// The words a discovery is registered and configured by (`[reach] discovery`).
pub mod discovery {
    /// DNS-SD on the local network: a standard record a system browser lists.
    pub const DNSSD: &str = "dnssd";
    /// Every word a config may name.
    pub const ALL: [&str; 1] = [DNSSD];
}

/// One way to dial a found gateway: a route's word and that route's own address text.
#[derive(Clone, PartialEq, Eq)]
pub struct Hint {
    pub route: &'static str,
    pub addr: String,
}

/// The route's word alone: an address is never formatted into a log line or a test failure.
impl fmt::Debug for Hint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hint({})", self.route)
    }
}

/// A gateway a discovery found. It is a place to dial, never a reason to trust: pairing still decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// The name the gateway is listed under.
    pub label: String,
    /// The gateway key's public tag ([`crate::PeerId::tag`]): how a paired client picks its own gateway out of a
    /// browse. Anyone on the network can announce any tag.
    pub tag: String,
    pub hints: Vec<Hint>,
}

/// A running browse.
pub trait Browse: Send {
    /// The next gateway found; None when the browse is over.
    fn next(&mut self) -> BoxFuture<'_, Option<Found>>;
}

/// A way to find gateways before a session exists.
pub trait Discovery: Send + Sync {
    /// The word this discovery is registered and configured by.
    fn kind(&self) -> &'static str;
    fn browse(&self) -> Box<dyn Browse>;
}
