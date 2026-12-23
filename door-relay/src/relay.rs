//! The relay itself: public UDP ports on one side, one session to the gateway on the other.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use iroh::endpoint::VarInt;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use reach_core::close::{DONE, REFUSED};
use reach_core::door_relay::{
    Frame, Kind, FLOWS_MAX, FLOWS_PER_SOURCE, IDLE_MS, PACKET_MAX, RELAY_FLOW, UNANSWERED_MS,
};
use reach_core::roles::DOOR_ALPN;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::leg::{Leg, Reader, READ};
use crate::share::{For, Queue, Queued};
use crate::{open_error, OpenError, Plan};

/// The first wait before the relay dials the gateway again, doubling to [`RETRY_MAX`].
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);
/// How long a new session is watched before it counts as taken: a gateway that refuses the relay's key closes the
/// session just after the handshake.
const SETTLE: Duration = Duration::from_millis(300);
/// How many words may wait for the control stream ([`Word`]). Full, a newcomer's packet is dropped and it takes no
/// place: its client sends again.
const WORDS_MAX: usize = 64;
/// How many entries of either queue one flow that is not admitted may have waiting.
const FLOW_SHARE: usize = 4;
/// How many the flows of one [`source`] that are not admitted may have waiting, those already ended included: it takes
/// more than one source to fill a queue.
const SOURCE_SHARE: usize = FLOWS_PER_SOURCE * FLOW_SHARE;
/// How many packets too large for a datagram may wait for the control stream from every flow that is not admitted.
const LARGE_UNADMITTED: usize = 64;
/// How many of them one admitted flow may have waiting.
const ADMITTED_SHARE: usize = 16;
/// Every admitted flow has its share, whatever flows that are not admitted send.
const LARGE_MAX: usize = LARGE_UNADMITTED + FLOWS_MAX * ADMITTED_SHARE;
const _: () = assert!(SOURCE_SHARE < WORDS_MAX && SOURCE_SHARE < LARGE_UNADMITTED);

/// What waits for the control stream, in the order it is written.
#[derive(Debug, PartialEq, Eq)]
enum Word {
    /// A new flow and its first packet; and before them the end of the flow whose place it took. One entry, so that
    /// nothing comes between.
    Open {
        flow: u32,
        kind: Kind,
        first: Vec<u8>,
        evicted: Option<u32>,
    },
    /// A packet of a flow whose `open` may still be waiting: it must not overtake it.
    Packet {
        flow: u32,
        bytes: Vec<u8>,
    },
    Gone {
        flow: u32,
    },
}

/// The session to the gateway, as the socket readers see it. They never wait for it: what is a datagram is sent, and
/// what belongs on the control stream is queued for the one writer ([`write`]), or dropped.
struct Up {
    leg: Arc<Leg>,
    words: Queue<Word>,
    large: Queue<Large>,
}

/// A packet of an open flow that is too large for a datagram.
struct Large {
    flow: u32,
    bytes: Vec<u8>,
}

/// The writer's end of an [`Up`]'s queues. They end with the session.
struct Waiting {
    words: mpsc::Receiver<Queued<Word>>,
    large: mpsc::Receiver<Queued<Large>>,
}

impl Up {
    fn new(leg: Arc<Leg>) -> (Arc<Up>, Waiting) {
        let (words, words_out) = Queue::new(WORDS_MAX);
        let (large, large_out) = Queue::new(LARGE_MAX);
        let waiting = Waiting {
            words: words_out,
            large: large_out,
        };
        (Arc::new(Up { leg, words, large }), waiting)
    }
}

/// A flow a packet belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    flow: u32,
    opened: bool,
    admitted: bool,
}

/// Queue a packet too large for a datagram, within its sender's share.
fn push_large(large: &Queue<Large>, known: Known, from: SocketAddr, packet: &[u8]) -> bool {
    let flow = known.flow;
    let bytes = packet.to_vec();
    if known.admitted {
        large.push(Large { flow, bytes }, &[(For::Flow(flow), ADMITTED_SHARE)])
    } else {
        let limits = [
            (For::Flow(flow), FLOW_SHARE),
            (For::Source(source(&from)), SOURCE_SHARE),
            (For::Unadmitted, LARGE_UNADMITTED),
        ];
        large.push(Large { flow, bytes }, &limits)
    }
}

/// One browser address at one door, at the relay.
struct Entry {
    flow: u32,
    began: Instant,
    seen: Instant,
    /// Its `open` was written, so its packets may go as datagrams.
    opened: bool,
    /// The home door has answered it at least once.
    answered: bool,
    /// The gateway says a session on it was admitted, and has not said that it ended.
    admitted: bool,
}

/// Who a packet counts as coming from: its IPv4 address, or the first 64 bits of its IPv6 one, since one sender
/// commonly owns all of a /64.
fn source(from: &SocketAddr) -> IpAddr {
    match from.ip().to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::from([a, b, c, d, 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

#[derive(Default)]
struct Table {
    by_addr: HashMap<(Kind, SocketAddr), Entry>,
    by_flow: HashMap<u32, (Kind, SocketAddr)>,
}

impl Table {
    fn remove(&mut self, flow: u32) {
        if let Some(key) = self.by_flow.remove(&flow) {
            self.by_addr.remove(&key);
        }
    }
}

/// Where an arriving packet goes.
enum Place {
    Known(u32),
    /// A new flow; and the flow that gave it its place, when its source or the relay was full.
    New(u32, Option<u32>),
    /// Nowhere: every place is held by an admitted flow.
    Full,
}

struct RelayInner {
    gateway: EndpointAddr,
    up: Mutex<Option<Arc<Up>>>,
    table: Mutex<Table>,
    /// Held while a flow is given or loses its place and the word for it is queued, so the words keep the order of the
    /// table's changes. Never across a wait.
    changing: Mutex<()>,
    next_flow: AtomicU32,
    sockets: HashMap<Kind, Arc<UdpSocket>>,
    from_browsers: AtomicU64,
    to_browsers: AtomicU64,
    sessions: AtomicUsize,
}

impl RelayInner {
    fn up(&self) -> Option<Arc<Up>> {
        self.up
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_up(&self, up: Option<Arc<Up>>) {
        *self.up.lock().unwrap_or_else(PoisonError::into_inner) = up;
    }

    fn leg(&self) -> Option<Arc<Leg>> {
        self.up().map(|up| Arc::clone(&up.leg))
    }

    fn changing(&self) -> std::sync::MutexGuard<'_, ()> {
        self.changing.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The flow `from` has at the door of `kind`.
    fn known(&self, kind: Kind, from: SocketAddr) -> Option<Known> {
        let mut table = self.table();
        let entry = table.by_addr.get_mut(&(kind, from))?;
        entry.seen = Instant::now();
        Some(Known {
            flow: entry.flow,
            opened: entry.opened,
            admitted: entry.admitted,
        })
    }

    /// `flow`'s `open` was written.
    fn opened(&self, flow: u32) {
        let mut table = self.table();
        let Some(key) = table.by_flow.get(&flow).copied() else {
            return;
        };
        if let Some(entry) = table.by_addr.get_mut(&key) {
            entry.opened = true;
        }
    }

    /// Pass one packet from a browser on, or drop it. It never waits: the packets of every other browser at this door
    /// are behind it.
    fn pass(&self, up: &Up, kind: Kind, from: SocketAddr, packet: &[u8]) {
        match self.known(kind, from) {
            Some(known) if known.opened => {
                if !up.leg.datagram(known.flow, packet) {
                    let _kept = push_large(&up.large, known, from, packet);
                }
            }
            Some(Known { flow, .. }) => {
                let bytes = packet.to_vec();
                let limits = [
                    (For::Flow(flow), FLOW_SHARE),
                    (For::Source(source(&from)), SOURCE_SHARE),
                ];
                let _kept = up.words.push(Word::Packet { flow, bytes }, &limits);
            }
            None => {
                let _changing = self.changing();
                // The session may have ended, and its flows with it, since `up` was read.
                if let Some(up) = self.up() {
                    self.newcomer(&up.words, kind, from, packet);
                }
            }
        }
    }

    /// The first packet from `from`: a place, and the words that say so, or neither when `words` is full or its source
    /// has its share waiting. Called with [`RelayInner::changing`] held.
    fn newcomer(&self, words: &Queue<Word>, kind: Kind, from: SocketAddr, packet: &[u8]) {
        let Some(mut shares) = words.shares(&[(For::Source(source(&from)), SOURCE_SHARE)]) else {
            return;
        };
        let Some(room) = words.room() else {
            return;
        };
        let first = packet.to_vec();
        let (flow, word) = match self.place(kind, from) {
            Place::New(flow, evicted) => {
                let word = Word::Open {
                    flow,
                    kind,
                    first,
                    evicted,
                };
                (flow, word)
            }
            Place::Known(flow) => (flow, Word::Packet { flow, bytes: first }),
            Place::Full => return,
        };
        // A new flow has nothing waiting, so this is never refused to an `open`.
        if let Some(own) = words.shares(&[(For::Flow(flow), FLOW_SHARE)]) {
            shares.extend(own);
            room.send((word, shares));
        }
    }

    /// The flow of a packet from `from` at the door of `kind`. An admitted flow keeps its place: only the
    /// others give theirs up. A newcomer from a [`source`] that holds [`FLOWS_PER_SOURCE`] of those takes the place of
    /// that source's quietest one, so one sender on many ports holds a few places at most. A full relay gives a
    /// newcomer the place of the oldest flow the home door never answered, else of the quietest one that is not
    /// admitted: the home door answers before any admission, so an answered flow proves nothing. When every place is
    /// admitted the newcomer is turned away.
    fn place(&self, kind: Kind, from: SocketAddr) -> Place {
        let mut table = self.table();
        let now = Instant::now();
        if let Some(entry) = table.by_addr.get_mut(&(kind, from)) {
            entry.seen = now;
            return Place::Known(entry.flow);
        }
        let evictable = || table.by_addr.iter().filter(|(_, entry)| !entry.admitted);
        let sender = source(&from);
        let own = || evictable().filter(|((_, addr), _)| source(addr) == sender);
        let victim = if own().count() >= FLOWS_PER_SOURCE {
            own().min_by_key(|(_, entry)| entry.seen)
        } else if table.by_addr.len() >= FLOWS_MAX {
            let unanswered = evictable()
                .filter(|(_, entry)| !entry.answered)
                .min_by_key(|(_, entry)| entry.began);
            let Some(victim) =
                unanswered.or_else(|| evictable().min_by_key(|(_, entry)| entry.seen))
            else {
                return Place::Full;
            };
            Some(victim)
        } else {
            None
        };
        let victim = victim.map(|(_, entry)| entry.flow);
        if let Some(victim) = victim {
            table.remove(victim);
        }
        let flow = loop {
            let candidate = self.next_flow.fetch_add(1, Ordering::Relaxed);
            if candidate != RELAY_FLOW && !table.by_flow.contains_key(&candidate) {
                break candidate;
            }
        };
        table.by_addr.insert(
            (kind, from),
            Entry {
                flow,
                began: now,
                seen: now,
                opened: false,
                answered: false,
                admitted: false,
            },
        );
        table.by_flow.insert(flow, (kind, from));
        Place::New(flow, victim)
    }

    /// The gateway's word about `flow`: it carries an admitted session, or no longer does.
    fn vouched(&self, flow: u32, on: bool) {
        let mut table = self.table();
        let Some(key) = table.by_flow.get(&flow).copied() else {
            return;
        };
        if let Some(entry) = table.by_addr.get_mut(&key) {
            entry.admitted = on;
            // The home door answered it, whichever of its packets got here first.
            entry.answered = true;
        }
    }

    /// One of the home door's packets for `flow`, to the browser it belongs to.
    fn deliver(&self, flow: u32, packet: &[u8]) {
        let to = {
            let mut table = self.table();
            let Some(key) = table.by_flow.get(&flow).copied() else {
                return;
            };
            if let Some(entry) = table.by_addr.get_mut(&key) {
                entry.answered = true;
                entry.seen = Instant::now();
            }
            key
        };
        if let Some(socket) = self.sockets.get(&to.0) {
            self.to_browsers.fetch_add(1, Ordering::Relaxed);
            // A full socket buffer is a lost packet, as on any path.
            let _lost = socket.try_send_to(packet, to.1);
        }
    }

    /// End the flows that are over: answered and idle for [`IDLE_MS`], or never answered for [`UNANSWERED_MS`]. `tell`
    /// says so to the gateway; one it has no room for keeps its place until the next time, since the gateway still
    /// holds it. Called with [`RelayInner::changing`] held.
    fn expire(&self, mut tell: impl FnMut(u32) -> bool) -> Vec<u32> {
        let mut table = self.table();
        let mut gone: Vec<u32> = table
            .by_addr
            .values()
            .filter(|entry| {
                if entry.answered {
                    entry.seen.elapsed() >= Duration::from_millis(IDLE_MS)
                } else {
                    entry.began.elapsed() >= Duration::from_millis(UNANSWERED_MS)
                }
            })
            .map(|entry| entry.flow)
            .collect();
        gone.retain(|flow| tell(*flow));
        for flow in &gone {
            table.remove(*flow);
        }
        gone
    }
}

/// Read one door's UDP port and pass what arrives to the gateway ([`RelayInner::pass`]).
async fn inbound(kind: Kind, socket: Arc<UdpSocket>, inner: Arc<RelayInner>) {
    let mut buf = vec![0u8; READ];
    loop {
        let Ok((n, from)) = socket.recv_from(&mut buf).await else {
            // A send's "nothing there" surfacing on this socket: wait, never spin.
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        if n == 0 || n > PACKET_MAX {
            continue;
        }
        // No session to the gateway: nothing is carried, and nothing is remembered of who asked.
        let Some(up) = inner.up() else {
            continue;
        };
        inner.from_browsers.fetch_add(1, Ordering::Relaxed);
        inner.pass(&up, kind, from, &buf[..n]);
    }
}

/// Write one word. False when the session is over.
async fn write_word(leg: &Leg, word: Word, inner: &RelayInner) -> bool {
    match word {
        Word::Open {
            flow,
            kind,
            first,
            evicted,
        } => {
            let ended = match evicted {
                Some(flow) => leg.frame(&Frame::Gone { flow }).await,
                None => true,
            };
            let opened = ended && leg.open(flow, kind, &first).await;
            if opened {
                inner.opened(flow);
            }
            opened
        }
        Word::Packet { flow, bytes } => leg.stream(flow, &bytes).await,
        Word::Gone { flow } => leg.frame(&Frame::Gone { flow }).await,
    }
}

/// The one writer of a session's control stream, until the session or its queues end. Neither queue waits for the other
/// to be empty.
async fn write(leg: &Leg, mut waiting: Waiting, inner: &RelayInner) {
    loop {
        // An entry's shares are given back once it is written.
        let written = tokio::select! {
            word = waiting.words.recv() => match word {
                Some((word, _shares)) => write_word(leg, word, inner).await,
                None => false,
            },
            large = waiting.large.recv() => match large {
                Some((Large { flow, bytes }, _shares)) => leg.stream(flow, &bytes).await,
                None => false,
            },
        };
        if !written {
            return;
        }
    }
}

/// End the flows whose time is over, once a second.
async fn sweep(inner: Arc<RelayInner>) {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        tick.tick().await;
        let _changing = inner.changing();
        let up = inner.up();
        inner.expire(|flow| match &up {
            Some(up) => up.words.push(Word::Gone { flow }, &[]),
            None => true,
        });
    }
}

async fn dial(
    endpoint: &Endpoint,
    inner: &RelayInner,
) -> Result<(Reader, Arc<Leg>, Waiting), OpenError> {
    let conn = endpoint
        .connect(inner.gateway.clone(), DOOR_ALPN)
        .await
        .map_err(|err| open_error("door relay connect", err))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|err| open_error("door relay stream", err))?;
    // A gateway that does not take this key closes the session just after the handshake.
    if tokio::time::timeout(SETTLE, conn.closed()).await.is_ok() {
        return Err(open_error("door relay", "the gateway closed the session"));
    }
    let leg = Leg::new(conn.clone(), send);
    // Before any flow: a gateway sends `admitted` only to a relay that said it reads it.
    if !leg.frame(&Frame::reads_admitted()).await {
        return Err(open_error("door relay", "the gateway closed the session"));
    }
    let (up, waiting) = Up::new(Arc::clone(&leg));
    inner.set_up(Some(up));
    inner.sessions.fetch_add(1, Ordering::Relaxed);
    Ok((Reader::new(conn, recv), leg, waiting))
}

/// What the gateway sends, until the session ends.
async fn read(reader: &mut Reader, inner: &RelayInner) {
    while let Some(frame) = reader.next().await {
        match frame {
            Frame::Packet { flow, bytes } => inner.deliver(flow, &bytes),
            Frame::Gone { flow } => inner.table().remove(flow),
            Frame::Admitted { flow, on } => inner.vouched(flow, on),
            // `open` is not the helper's to send.
            Frame::Open { .. } => {
                reader.conn().close(VarInt::from_u32(REFUSED), b"door");
                return;
            }
        }
    }
}

/// Keep one session to the gateway: read it to its end, forget its flows, dial again.
async fn upstream(endpoint: Endpoint, inner: Arc<RelayInner>) {
    let mut wait = RETRY_MIN;
    loop {
        if let Ok((mut reader, leg, waiting)) = dial(&endpoint, &inner).await {
            let began = Instant::now();
            // Whichever ends first ends the session, and what is still queued for it is dropped here.
            tokio::select! {
                () = read(&mut reader, &inner) => {}
                () = write(&leg, waiting, &inner) => {}
            }
            leg.conn().close(VarInt::from_u32(DONE), b"");
            // Every flow rode that session.
            {
                let _changing = inner.changing();
                inner.set_up(None);
                *inner.table() = Table::default();
                // The next session numbers its flows from 1 again: the gateway refuses a number that is not larger
                // than the last it saw on that session, and the counter wraps at 2^32.
                inner.next_flow.store(1, Ordering::Relaxed);
            }
            if began.elapsed() >= RETRY_MAX {
                wait = RETRY_MIN;
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
    }
}

/// A relay: a paired device with a public address that passes browsers' sealed packets to the gateway's home doors.
pub struct DoorRelay {
    endpoint: Endpoint,
    inner: Arc<RelayInner>,
    listening: HashMap<Kind, SocketAddr>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for DoorRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DoorRelay({} flow(s))", self.flows())
    }
}

impl DoorRelay {
    /// Bind an endpoint with `key` under `plan` and run the relay on it ([`DoorRelay::spawn_on`]).
    pub async fn spawn(
        key: SecretKey,
        plan: Plan,
        gateway: EndpointAddr,
        listen: &[(Kind, SocketAddr)],
    ) -> Result<Self, OpenError> {
        if listen.is_empty() {
            return Err(open_error("door relay", "no door is listed"));
        }
        let endpoint = crate::bind(plan, key).await?;
        Self::spawn_on(endpoint, gateway, listen).await
    }

    /// Listen on each address of `listen` (UDP) and keep a `vulpine/door/1` session from `endpoint` to `gateway`.
    /// The endpoint's key must have a row at the gateway that grants `door`. A gateway that cannot be reached, or
    /// does not take this key, is no error: it is dialed again with a growing wait (1 s doubling to 60 s), and
    /// nothing is carried meanwhile ([`DoorRelay::connected`]). A port that cannot be bound fails the call, and
    /// the endpoint is closed.
    pub async fn spawn_on(
        endpoint: Endpoint,
        gateway: EndpointAddr,
        listen: &[(Kind, SocketAddr)],
    ) -> Result<Self, OpenError> {
        let bound = Self::listen(listen).await;
        let (sockets, listening) = match bound {
            Ok(bound) => bound,
            Err(err) => {
                endpoint.close().await;
                return Err(err);
            }
        };
        Ok(Self::run(endpoint, gateway, sockets, listening))
    }

    #[allow(clippy::type_complexity)]
    async fn listen(
        listen: &[(Kind, SocketAddr)],
    ) -> Result<(HashMap<Kind, Arc<UdpSocket>>, HashMap<Kind, SocketAddr>), OpenError> {
        if listen.is_empty() {
            return Err(open_error("door relay", "no door is listed"));
        }
        let mut sockets = HashMap::new();
        let mut listening = HashMap::new();
        for (kind, addr) in listen {
            if sockets.contains_key(kind) {
                return Err(open_error("door relay", "duplicate door"));
            }
            let socket = UdpSocket::bind(addr)
                .await
                .map_err(|err| open_error("door relay bind", err.kind()))?;
            let bound = socket
                .local_addr()
                .map_err(|err| open_error("door relay bind", err.kind()))?;
            listening.insert(*kind, bound);
            sockets.insert(*kind, Arc::new(socket));
        }
        Ok((sockets, listening))
    }

    fn run(
        endpoint: Endpoint,
        gateway: EndpointAddr,
        sockets: HashMap<Kind, Arc<UdpSocket>>,
        listening: HashMap<Kind, SocketAddr>,
    ) -> Self {
        let inner = Arc::new(RelayInner {
            gateway,
            up: Mutex::new(None),
            table: Mutex::new(Table::default()),
            changing: Mutex::new(()),
            next_flow: AtomicU32::new(1),
            sockets,
            from_browsers: AtomicU64::new(0),
            to_browsers: AtomicU64::new(0),
            sessions: AtomicUsize::new(0),
        });
        let mut tasks = vec![
            tokio::spawn(upstream(endpoint.clone(), Arc::clone(&inner))),
            tokio::spawn(sweep(Arc::clone(&inner))),
        ];
        for (kind, socket) in &inner.sockets {
            tasks.push(tokio::spawn(inbound(
                *kind,
                Arc::clone(socket),
                Arc::clone(&inner),
            )));
        }
        DoorRelay {
            endpoint,
            inner,
            listening,
            tasks,
        }
    }

    /// The UDP address the relay listens on for the door of `kind`.
    pub fn local_addr(&self, kind: Kind) -> Option<SocketAddr> {
        self.listening.get(&kind).copied()
    }

    /// True while the relay holds a session the gateway took.
    pub fn connected(&self) -> bool {
        self.inner.leg().is_some()
    }

    /// How many sessions to the gateway it has held.
    pub fn sessions(&self) -> usize {
        self.inner.sessions.load(Ordering::Relaxed)
    }

    /// The flows it carries now.
    pub fn flows(&self) -> usize {
        self.inner.table().by_addr.len()
    }

    /// How many of them carry a session the gateway admitted, by the gateway's word.
    pub fn admitted(&self) -> usize {
        let table = self.inner.table();
        table
            .by_addr
            .values()
            .filter(|entry| entry.admitted)
            .count()
    }

    /// Packets so far: taken from browsers while a session was up, and sent to browsers.
    pub fn carried(&self) -> (u64, u64) {
        (
            self.inner.from_browsers.load(Ordering::Relaxed),
            self.inner.to_browsers.load(Ordering::Relaxed),
        )
    }

    /// Packets sent to the gateway by lane, on the session held now (as datagrams, on the stream, refused as too
    /// large), then the largest datagram that session takes.
    pub fn lanes(&self) -> ([u64; 3], Option<usize>) {
        match self.inner.leg() {
            Some(leg) => (leg.lanes(), leg.conn().max_datagram_size()),
            None => ([0; 3], None),
        }
    }

    pub async fn shutdown(self) {
        for task in &self.tasks {
            task.abort();
        }
        if let Some(leg) = self.inner.leg() {
            leg.conn().close(VarInt::from_u32(DONE), b"");
        }
        self.endpoint.close().await;
    }
}

#[cfg(test)]
#[path = "relay_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "formal_relay_state_tests.rs"]
mod formal_relay_state_tests;
