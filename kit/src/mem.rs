//! An in-memory carrier: sessions between two ends in one process, with real waiting and no runtime.
//!
//! - [`pair`] gives the two ends of one session, for a protocol test that needs a [`Session`] and no network.
//! - [`MemCarrier`] puts a paired list and the accept rule in front of it, and passes the kit ([`crate::check`]).
//! - [`block_on`] drives a future on the calling thread, for a test with no executor of its own.
//!
//! Streams are reliable and ordered, datagrams are delivered whole and in order, and nothing is ever lost: this
//! carrier is for a protocol's logic, not for its behavior under faults.

use std::collections::VecDeque;
use std::future::{poll_fn, Future};
use std::pin::pin;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use reach_core::accept::admit;
use reach_core::attest::AttestMode;
use reach_core::pairing::Paired;
use reach_core::path::{route, via, OpenError, PathReport};
use reach_core::roles::{Grants, Role};
use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Pipe, RecvPipe, Route, SendPipe, Session,
};
use reach_core::PeerId;

use crate::{Carrier, Client};

/// One stream: the bytes on their way to each end, and how each direction ended.
#[derive(Default)]
struct Stream {
    /// `to[end]`: bytes written toward `end` and not yet read.
    to: [VecDeque<u8>; 2],
    /// The writer toward `end` finished.
    finished: [bool; 2],
    /// The writer toward `end` reset the stream, or `end` told it to stop.
    reset: [Option<u32>; 2],
}

/// Everything two ends share. One lock and one waker list: any change wakes every waiter, which is coarse and
/// cannot miss a wakeup.
#[derive(Default)]
struct Hub {
    datagrams: [VecDeque<Bytes>; 2],
    /// Streams the other end opened, waiting for `accept_bi`.
    incoming: [VecDeque<usize>; 2],
    /// One-way streams the other end opened, waiting for `accept_uni`.
    incoming_uni: [VecDeque<usize>; 2],
    /// How many things (stream writes, datagrams) each end has been sent.
    heard: [u64; 2],
    streams: Vec<Stream>,
    closed: Option<Ended>,
    wakers: Vec<Waker>,
}

impl Hub {
    fn wake(&mut self) {
        for waker in self.wakers.drain(..) {
            waker.wake();
        }
    }

    fn wait<T>(&mut self, cx: &Context<'_>) -> Poll<T> {
        self.wakers.push(cx.waker().clone());
        Poll::Pending
    }
}

type Shared = Arc<Mutex<Hub>>;

fn lock(hub: &Shared) -> MutexGuard<'_, Hub> {
    hub.lock().unwrap_or_else(PoisonError::into_inner)
}

fn close_hub(hub: &Shared, code: u32, reason: &[u8]) {
    let mut hub = lock(hub);
    if hub.closed.is_none() {
        hub.closed = Some(Ended {
            code: Some(code),
            reason: String::from_utf8_lossy(reason).into_owned(),
        });
    }
    hub.wake();
}

/// One end of an in-memory session.
pub struct MemSession {
    hub: Shared,
    /// This end: 0 dialed, 1 listened.
    end: usize,
    peer: PeerId,
    alpn: Vec<u8>,
    datagram_max: Option<usize>,
}

struct MemSend {
    hub: Shared,
    stream: usize,
    /// The end these bytes go to.
    to: usize,
}

struct MemRecv {
    hub: Shared,
    stream: usize,
    /// The end that reads.
    at: usize,
}

impl SendPipe for MemSend {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        let mut hub = lock(&self.hub);
        let result = if let Some(ended) = &hub.closed {
            Err(ended.clone())
        } else if let Some(code) = hub.streams[self.stream].reset[self.to] {
            Err(Ended {
                code: Some(code),
                reason: "the stream was stopped".to_string(),
            })
        } else {
            hub.streams[self.stream].to[self.to].extend(bytes);
            hub.heard[self.to] += 1;
            hub.wake();
            Ok(())
        };
        Box::pin(std::future::ready(result))
    }

    fn finish(&mut self) -> Result<(), Ended> {
        let mut hub = lock(&self.hub);
        hub.streams[self.stream].finished[self.to] = true;
        hub.wake();
        Ok(())
    }

    fn reset(&mut self, code: u32) {
        let mut hub = lock(&self.hub);
        hub.streams[self.stream].reset[self.to] = Some(code);
        hub.wake();
    }
}

/// A sender dropped without `finish` ends its direction, as a QUIC stream does.
impl Drop for MemSend {
    fn drop(&mut self) {
        let _finished = self.finish();
    }
}

impl RecvPipe for MemRecv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(poll_fn(move |cx| {
            let mut hub = lock(&self.hub);
            let stream = &mut hub.streams[self.stream];
            let queue = &mut stream.to[self.at];
            if !queue.is_empty() {
                let n = buf.len().min(queue.len());
                for (slot, byte) in buf.iter_mut().zip(queue.drain(..n)) {
                    *slot = byte;
                }
                return Poll::Ready(Ok(Some(n)));
            }
            if let Some(code) = stream.reset[self.at] {
                return Poll::Ready(Err(Ended {
                    code: Some(code),
                    reason: "the stream was reset".to_string(),
                }));
            }
            if stream.finished[self.at] {
                return Poll::Ready(Ok(None));
            }
            match &hub.closed {
                Some(ended) => Poll::Ready(Err(ended.clone())),
                None => hub.wait(cx),
            }
        }))
    }

    fn stop(&mut self, code: u32) {
        let mut hub = lock(&self.hub);
        hub.streams[self.stream].reset[self.at] = Some(code);
        hub.wake();
    }
}

impl MemSession {
    /// This end's sending half of `stream`. Dropping it finishes its direction, which takes the hub's lock: never
    /// make one only to drop it while the lock is held.
    fn send_half(&self, stream: usize) -> Box<dyn SendPipe> {
        Box::new(MemSend {
            hub: Arc::clone(&self.hub),
            stream,
            to: 1 - self.end,
        })
    }

    fn recv_half(&self, stream: usize) -> Box<dyn RecvPipe> {
        Box::new(MemRecv {
            hub: Arc::clone(&self.hub),
            stream,
            at: self.end,
        })
    }

    fn pipe(&self, stream: usize) -> Pipe {
        Pipe {
            send: self.send_half(stream),
            recv: self.recv_half(stream),
        }
    }
}

impl Session for MemSession {
    fn peer(&self) -> PeerId {
        self.peer
    }

    fn alpn(&self) -> &[u8] {
        &self.alpn
    }

    fn caps(&self) -> Caps {
        Caps {
            datagram_max: self.datagram_max,
        }
    }

    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        let mut hub = lock(&self.hub);
        let result = match &hub.closed {
            Some(ended) => Err(OpenError::new(route::LOCAL, ended.to_string())),
            None => {
                let stream = hub.streams.len();
                hub.streams.push(Stream::default());
                hub.incoming[1 - self.end].push_back(stream);
                hub.wake();
                Ok(self.pipe(stream))
            }
        };
        Box::pin(std::future::ready(result))
    }

    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        Box::pin(poll_fn(move |cx| {
            let mut hub = lock(&self.hub);
            if let Some(stream) = hub.incoming[self.end].pop_front() {
                return Poll::Ready(Ok(self.pipe(stream)));
            }
            match &hub.closed {
                Some(ended) => Poll::Ready(Err(ended.clone())),
                None => hub.wait(cx),
            }
        }))
    }

    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        let mut hub = lock(&self.hub);
        let result = match &hub.closed {
            Some(ended) => Err(OpenError::new(route::LOCAL, ended.to_string())),
            None => {
                let stream = hub.streams.len();
                hub.streams.push(Stream::default());
                hub.incoming_uni[1 - self.end].push_back(stream);
                hub.wake();
                Ok(self.send_half(stream))
            }
        };
        Box::pin(std::future::ready(result))
    }

    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        Box::pin(poll_fn(move |cx| {
            let mut hub = lock(&self.hub);
            if let Some(stream) = hub.incoming_uni[self.end].pop_front() {
                return Poll::Ready(Ok(self.recv_half(stream)));
            }
            match &hub.closed {
                Some(ended) => Poll::Ready(Err(ended.clone())),
                None => hub.wait(cx),
            }
        }))
    }

    fn heard(&self) -> Option<u64> {
        Some(lock(&self.hub).heard[self.end])
    }

    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        let max = self.datagram_max.ok_or(DatagramError::Unsupported)?;
        let mut hub = lock(&self.hub);
        if hub.closed.is_some() {
            return Err(DatagramError::Closed);
        }
        if bytes.len() > max {
            return Err(DatagramError::TooLarge);
        }
        hub.datagrams[1 - self.end].push_back(bytes);
        hub.heard[1 - self.end] += 1;
        hub.wake();
        Ok(())
    }

    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        Box::pin(poll_fn(move |cx| {
            let mut hub = lock(&self.hub);
            if let Some(bytes) = hub.datagrams[self.end].pop_front() {
                return Poll::Ready(Ok(bytes));
            }
            match &hub.closed {
                Some(ended) => Poll::Ready(Err(ended.clone())),
                None => hub.wait(cx),
            }
        }))
    }

    fn path(&self) -> PathReport {
        PathReport {
            via: Some(via::LOCAL),
            rtt_ms: Some(0),
            punch_ms: None,
        }
    }

    fn close(&self, code: u32, reason: &[u8]) {
        close_hub(&self.hub, code, reason);
    }

    fn ended(&self) -> Option<Ended> {
        lock(&self.hub).closed.clone()
    }

    fn closed(&self) -> BoxFuture<'_, Ended> {
        Box::pin(poll_fn(move |cx| {
            let mut hub = lock(&self.hub);
            match &hub.closed {
                Some(ended) => Poll::Ready(ended.clone()),
                None => hub.wait(cx),
            }
        }))
    }
}

/// The two ends of one in-memory session for the protocol `alpn`: the dialer's end, which sees `listener` as its
/// peer, and the listener's end, which sees `dialer`. `datagram_max` is the carrier's cap; None makes it stream-only.
pub fn pair(
    dialer: PeerId,
    listener: PeerId,
    alpn: &[u8],
    datagram_max: Option<usize>,
) -> (MemSession, MemSession) {
    let hub = Shared::default();
    let end = |end, peer| MemSession {
        hub: Arc::clone(&hub),
        end,
        peer,
        alpn: alpn.to_vec(),
        datagram_max,
    };
    (end(0, listener), end(1, dialer))
}

/// A queue a future can wait on.
struct Waiting<T> {
    queue: VecDeque<T>,
    wakers: Vec<Waker>,
}

struct Inner {
    datagram_max: Option<usize>,
    gateway: PeerId,
    paired: Mutex<Vec<Paired>>,
    served: Mutex<Waiting<Box<dyn Session>>>,
    /// Every admitted session's hub, by the key that dialed it: what revoke closes.
    live: Mutex<Vec<(PeerId, Shared)>>,
    admitted: AtomicU64,
    next_key: AtomicU8,
}

/// The in-memory carrier behind a paired list and the accept rule ([`reach_core::accept::admit`]).
#[derive(Clone)]
pub struct MemCarrier(Arc<Inner>);

impl MemCarrier {
    /// A carrier whose sessions carry datagrams up to `datagram_max` bytes; None makes it stream-only, as a tunnel
    /// route is.
    pub fn new(datagram_max: Option<usize>) -> Self {
        MemCarrier(Arc::new(Inner {
            datagram_max,
            gateway: PeerId::from_bytes([0xFE; 32]),
            paired: Mutex::default(),
            served: Mutex::new(Waiting {
                queue: VecDeque::new(),
                wakers: Vec::new(),
            }),
            live: Mutex::default(),
            admitted: AtomicU64::new(0),
            next_key: AtomicU8::new(1),
        }))
    }

    /// Close `peer`'s live sessions with `code`, leaving its row: what a listener's owner does when it ends a
    /// session for a reason of its own.
    pub fn close_sessions(&self, peer: PeerId, code: u32, reason: &[u8]) {
        let mut live = self.0.live.lock().unwrap_or_else(PoisonError::into_inner);
        live.retain(|(key, hub)| {
            if *key == peer {
                close_hub(hub, code, reason);
            }
            *key != peer
        });
    }

    fn client(&self, paired: bool) -> Client {
        let n = self.0.next_key.fetch_add(1, Ordering::Relaxed);
        let peer = PeerId::from_bytes([n; 32]);
        if paired {
            let mut rows = self.0.paired.lock().unwrap_or_else(PoisonError::into_inner);
            rows.push(Paired {
                label: format!("client-{n}"),
                endpoint_id: peer.to_string(),
                role: Role::Client,
                grants: Grants::for_role(Role::Client),
                attestation: None,
                passkey: None,
                pre_custody: false,
                paired_at: 1,
                last_seen: 1,
            });
        }
        Client {
            peer,
            route: Box::new(MemRoute {
                carrier: Arc::clone(&self.0),
                peer,
            }),
        }
    }
}

struct MemRoute {
    carrier: Arc<Inner>,
    peer: PeerId,
}

impl Route for MemRoute {
    fn kind(&self) -> &'static str {
        route::LOCAL
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        let carrier = &self.carrier;
        let (mine, theirs) = pair(self.peer, carrier.gateway, alpn, carrier.datagram_max);
        let id = self.peer.to_string();
        let decision = {
            let rows = carrier
                .paired
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let row = rows.iter().find(|row| row.endpoint_id == id);
            admit(row, alpn, AttestMode::Sensitive, || false)
        };
        match decision.refusal() {
            // As a QUIC carrier does it: the dial completes and the session is closed with the rule's code.
            Some((code, reason)) => close_hub(&mine.hub, code, reason),
            None => {
                let mut live = carrier.live.lock().unwrap_or_else(PoisonError::into_inner);
                live.push((self.peer, Arc::clone(&mine.hub)));
                drop(live);
                carrier.admitted.fetch_add(1, Ordering::SeqCst);
                let mut served = carrier
                    .served
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                served.queue.push_back(Box::new(theirs));
                for waker in served.wakers.drain(..) {
                    waker.wake();
                }
            }
        }
        Box::pin(std::future::ready(Ok(Box::new(mine) as Box<dyn Session>)))
    }
}

impl Carrier for MemCarrier {
    fn name(&self) -> &'static str {
        match self.0.datagram_max {
            Some(_) => "mem",
            None => "mem (streams only)",
        }
    }

    fn paired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(std::future::ready(self.client(true)))
    }

    fn unpaired_client(&self) -> BoxFuture<'_, Client> {
        Box::pin(std::future::ready(self.client(false)))
    }

    fn served(&self) -> BoxFuture<'_, Result<Box<dyn Session>, Ended>> {
        Box::pin(poll_fn(move |cx| {
            let mut served = self.0.served.lock().unwrap_or_else(PoisonError::into_inner);
            match served.queue.pop_front() {
                Some(session) => Poll::Ready(Ok(session)),
                None => {
                    served.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        }))
    }

    fn revoke(&self, peer: PeerId) -> BoxFuture<'_, ()> {
        let id = peer.to_string();
        let mut rows = self.0.paired.lock().unwrap_or_else(PoisonError::into_inner);
        rows.retain(|row| row.endpoint_id != id);
        drop(rows);
        self.close_sessions(peer, reach_core::close::REVOKED, b"revoked");
        Box::pin(std::future::ready(()))
    }

    fn admitted(&self) -> u64 {
        self.0.admitted.load(Ordering::SeqCst)
    }

    fn settle(&self) -> BoxFuture<'_, ()> {
        // Admission is decided inside `connect`: nothing is still on its way.
        Box::pin(std::future::ready(()))
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Drive `future` to its end on the calling thread, parking between polls. For a test with no executor of its own;
/// a future that waits on something no other thread or task will ever do never returns.
pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut cx) {
            Poll::Ready(value) => return value,
            Poll::Pending => thread::park(),
        }
    }
}
