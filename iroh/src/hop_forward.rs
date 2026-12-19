//! The forwarder and the client's dial for `vulpine/hop/1`.
//!
//! - [`Forwarder`]: one endpoint that holds a hop session to the gateway and accepts hop sessions from clients. It
//!   keeps no paired list: it asks the gateway about each key ([`Frame::Ask`]) and carries nothing before a yes. A
//!   client's packets are relabeled from the client's flow `0` to the flow number the gateway was asked with, and
//!   back.
//! - [`through`]: the client's side. It opens the hop session, waits for `ready`, and returns the gateway's address
//!   on the client's own [`HopCarrier`]; dialing that address is an ordinary dial.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use iroh::endpoint::{Connection, ConnectionError, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey, TransportAddr};
use reach_core::close::{DONE, LIMIT, REFUSED};
use reach_core::hop::{Frame, Verdict, ASK_TIMEOUT_MS, CLIENT_FLOW, FLOWS_MAX};
use tokio::sync::{mpsc, oneshot, watch};

use super::{retag, Heard, HopCarrier, Leg, LegReader, HOP_ALPN, OPEN_WAIT, OUTBOUND};
use crate::attest::peer_id;
use crate::{open_error, EndpointPlan, OpenError};

/// The first wait before the forwarder dials the gateway again, doubling to [`RETRY_MAX`].
const RETRY_MIN: Duration = Duration::from_secs(1);
const RETRY_MAX: Duration = Duration::from_secs(60);

fn close(conn: &Connection, code: u32) {
    conn.close(VarInt::from_u32(code), b"hop");
}

/// One client being carried, or waiting for the gateway's answer.
struct Flow {
    /// Taken when the answer arrives.
    answer: Option<oneshot::Sender<Verdict>>,
    /// Packets from the gateway for this client. Dropping it ends the client's session.
    down: mpsc::Sender<Bytes>,
}

/// An ask that left for the gateway.
struct Asked {
    flow: u32,
    up: Arc<Leg>,
    answered: oneshot::Receiver<Verdict>,
    down: mpsc::Receiver<Bytes>,
}

struct Inner {
    gateway: EndpointAddr,
    /// The session to the gateway, while there is one.
    up: Mutex<Option<Arc<Leg>>>,
    flows: Mutex<HashMap<u32, Flow>>,
    /// How many flows there are, sent on every change: what waits for a flow to end waits on this.
    count: watch::Sender<usize>,
    /// Asks leave in the order their flow numbers were taken: the gateway refuses a number that goes back.
    asking: tokio::sync::Mutex<()>,
    next_flow: AtomicU32,
    /// Client sessions open, carried or not yet answered.
    sessions: AtomicUsize,
    to_gateway: AtomicU64,
    to_clients: AtomicU64,
    quirks: Quirks,
}

/// Tests only: ways a forwarder is made to misbehave or to stand in for a narrower network.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, Default)]
pub struct Quirks {
    /// The key every ask names, in place of the key the client proved.
    pub claim: Option<EndpointId>,
    /// Treat every hop session's datagrams as at most this many bytes.
    pub datagram_cap: Option<usize>,
}

impl Inner {
    fn flows(&self) -> std::sync::MutexGuard<'_, HashMap<u32, Flow>> {
        self.flows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the flows and send their new count.
    fn edit<R>(&self, change: impl FnOnce(&mut HashMap<u32, Flow>) -> R) -> R {
        let mut flows = self.flows();
        let out = change(&mut flows);
        self.count.send_replace(flows.len());
        out
    }

    fn up(&self) -> Option<Arc<Leg>> {
        self.up
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_up(&self, leg: Option<Arc<Leg>>) {
        *self.up.lock().unwrap_or_else(PoisonError::into_inner) = leg;
    }

    /// Ask the gateway about `key` on a new flow. None when there is no session to the gateway.
    async fn ask(&self, key: EndpointId) -> Option<Asked> {
        let _in_order = self.asking.lock().await;
        let up = self.up()?;
        let flow = self.next_flow.fetch_add(1, Ordering::Relaxed);
        let (answer, answered) = oneshot::channel();
        let (down, carried) = mpsc::channel(OUTBOUND);
        self.edit(|flows| {
            flows.insert(
                flow,
                Flow {
                    answer: Some(answer),
                    down,
                },
            )
        });
        let ask = Frame::Ask {
            flow,
            key: peer_id(self.quirks.claim.unwrap_or(key)),
        };
        if !up.frame(&ask).await {
            self.edit(|flows| flows.remove(&flow));
            return None;
        }
        Some(Asked {
            flow,
            up,
            answered,
            down: carried,
        })
    }

    /// The flow is over: tell the gateway, unless the gateway's session already dropped it.
    async fn forget(&self, flow: u32, up: &Leg) {
        let ours = self.edit(|flows| flows.remove(&flow)).is_some();
        if ours {
            up.frame(&Frame::Gone { flow }).await;
        }
    }

    /// One thing the gateway said. False when it is not the gateway's to say: the session ends.
    fn heard(&self, heard: Heard) -> bool {
        match heard {
            Heard::Packet { flow, whole } => {
                // Only an answered flow carries; a packet with no room is lost.
                if let Some(entry) = self.flows().get(&flow).filter(|f| f.answer.is_none()) {
                    if entry.down.try_send(whole).is_ok() {
                        self.to_clients.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            Heard::Frame(Frame::Answer { flow, verdict }) => {
                let waiting = self.flows().get_mut(&flow).and_then(|f| f.answer.take());
                if let Some(waiting) = waiting {
                    let _gone = waiting.send(verdict);
                }
            }
            Heard::Frame(Frame::Gone { flow }) => {
                self.edit(|flows| flows.remove(&flow));
            }
            Heard::Frame(_) => return false,
        }
        true
    }

    /// Serve one client's hop session to its end.
    async fn serve(&self, conn: Connection) {
        let Ok(Ok((send, recv))) = tokio::time::timeout(OPEN_WAIT, conn.accept_bi()).await else {
            return close(&conn, REFUSED);
        };
        let leg = Leg::new(conn.clone(), send).capped(self.quirks.datagram_cap);
        let mut reader = LegReader::new(conn.clone(), recv);
        // The client names its gateway first; a forwarder for another gateway carries nothing for it.
        let ours = peer_id(self.gateway.id);
        match tokio::time::timeout(OPEN_WAIT, reader.next()).await {
            Ok(Some(Heard::Frame(Frame::Open { gateway }))) if gateway == ours => {}
            _ => return close(&conn, REFUSED),
        }
        let Some(asked) = self.ask(conn.remote_id()).await else {
            return close(&conn, LIMIT);
        };
        let Asked {
            flow,
            up,
            answered,
            mut down,
        } = asked;
        let waited = tokio::time::timeout(Duration::from_millis(ASK_TIMEOUT_MS), answered).await;
        let verdict = match waited {
            Ok(Ok(verdict)) => verdict,
            _ => Verdict::Busy,
        };
        if let Some(code) = verdict.close_code() {
            self.forget(flow, &up).await;
            return close(&conn, code);
        }
        if leg.frame(&Frame::Ready).await {
            loop {
                tokio::select! {
                    heard = reader.next() => match heard {
                        Some(Heard::Packet { flow: CLIENT_FLOW, whole }) => {
                            up.carry(retag(whole, flow)).await;
                            self.to_gateway.fetch_add(1, Ordering::Relaxed);
                        }
                        // A client's session has the one flow: anything else is lost.
                        Some(Heard::Packet { .. }) => {}
                        // A frame after `open`, or the end of the session.
                        _ => break,
                    },
                    packet = down.recv() => match packet {
                        Some(whole) => leg.carry(retag(whole, CLIENT_FLOW)).await,
                        // The gateway's session ended, or the gateway said the flow is gone.
                        None => break,
                    },
                }
            }
        }
        self.forget(flow, &up).await;
        close(&conn, DONE);
    }
}

/// The router's handler for a client's hop session.
#[derive(Clone)]
struct Serve(Arc<Inner>);

impl fmt::Debug for Serve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("hop::Serve")
    }
}

impl ProtocolHandler for Serve {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // Any key may ask to be carried; the gateway decides. A forwarder holds a bounded number of them.
        if self.0.sessions.fetch_add(1, Ordering::SeqCst) >= FLOWS_MAX {
            close(&conn, LIMIT);
        } else {
            self.0.serve(conn).await;
        }
        self.0.sessions.fetch_sub(1, Ordering::SeqCst);
        Ok(())
    }
}

/// Open the hop session to the gateway and make it the forwarder's upstream.
async fn dial(endpoint: &Endpoint, inner: &Inner) -> Result<LegReader, OpenError> {
    let conn = endpoint
        .connect(inner.gateway.clone(), HOP_ALPN)
        .await
        .map_err(|err| open_error("hop connect", err))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|err| open_error("hop stream", err))?;
    let leg = Leg::new(conn.clone(), send).capped(inner.quirks.datagram_cap);
    inner.set_up(Some(Arc::new(leg)));
    Ok(LegReader::new(conn, recv))
}

/// Keep one session to the gateway: read it to its end, drop its flows, dial again.
async fn upstream(endpoint: Endpoint, inner: Arc<Inner>, first: Option<LegReader>) {
    let mut reader = first;
    let mut wait = RETRY_MIN;
    loop {
        if let Some(mut live) = reader.take() {
            while let Some(heard) = live.next().await {
                // An answer shows the gateway still takes this forwarder: the next loss is retried soon.
                if matches!(heard, Heard::Frame(Frame::Answer { .. })) {
                    wait = RETRY_MIN;
                }
                if !inner.heard(heard) {
                    break;
                }
            }
            // Every flow rode that session: dropping them ends each client's session.
            inner.set_up(None);
            inner.edit(HashMap::clear);
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MAX);
        reader = dial(&endpoint, &inner).await.ok();
    }
}

/// A paired device that carries other paired devices' sessions to the gateway.
pub struct Forwarder {
    router: Router,
    inner: Arc<Inner>,
    upstream: tokio::task::JoinHandle<()>,
}

impl Forwarder {
    /// Bind an endpoint with `key` under `plan`, open the hop session to `gateway`, and accept clients. The key's
    /// row at the gateway must grant `vulpine/hop/1`; a gateway that refuses it shows as a session that carries no
    /// one, and is dialed again with a growing wait.
    pub async fn spawn(
        key: SecretKey,
        plan: EndpointPlan,
        gateway: EndpointAddr,
    ) -> Result<Self, OpenError> {
        Self::start(key, plan, gateway, Quirks::default(), false).await
    }

    /// [`Forwarder::spawn`] for a long-lived forwarder: a gateway that cannot be reached, or does not take this key
    /// yet, is no error. It is dialed again with a growing wait (1 s doubling to 60 s), and clients are closed with
    /// code 7 until it answers.
    pub async fn spawn_waiting(
        key: SecretKey,
        plan: EndpointPlan,
        gateway: EndpointAddr,
    ) -> Result<Self, OpenError> {
        Self::start(key, plan, gateway, Quirks::default(), true).await
    }

    /// True while this forwarder holds a session to its gateway. A gateway that refuses the key closes the session
    /// a moment after it opens, so this can read true briefly for a forwarder that carries no one.
    pub fn connected(&self) -> bool {
        self.inner.up().is_some()
    }

    /// Tests only: a forwarder with [`Quirks`]. It is how a test shows that the gateway binds a flow to the key it
    /// was asked about, and that a session with small datagrams still carries a handshake.
    #[doc(hidden)]
    pub async fn spawn_quirky(
        key: SecretKey,
        plan: EndpointPlan,
        gateway: EndpointAddr,
        quirks: Quirks,
    ) -> Result<Self, OpenError> {
        Self::start(key, plan, gateway, quirks, false).await
    }

    async fn start(
        key: SecretKey,
        plan: EndpointPlan,
        gateway: EndpointAddr,
        quirks: Quirks,
        waiting: bool,
    ) -> Result<Self, OpenError> {
        let endpoint = crate::bind_gate::bind(crate::builder(plan).secret_key(key))
            .await
            .map_err(|err| open_error("bind", err))?;
        let inner = Arc::new(Inner {
            gateway,
            up: Mutex::new(None),
            flows: Mutex::new(HashMap::new()),
            count: watch::Sender::new(0),
            asking: tokio::sync::Mutex::new(()),
            next_flow: AtomicU32::new(1),
            sessions: AtomicUsize::new(0),
            to_gateway: AtomicU64::new(0),
            to_clients: AtomicU64::new(0),
            quirks,
        });
        let first = match dial(&endpoint, &inner).await {
            Ok(reader) => Some(reader),
            Err(_) if waiting => None,
            Err(err) => return Err(err),
        };
        let upstream = tokio::spawn(upstream(endpoint.clone(), Arc::clone(&inner), first));
        let router = Router::builder(endpoint)
            .accept(HOP_ALPN, Serve(Arc::clone(&inner)))
            .spawn();
        Ok(Forwarder {
            router,
            inner,
            upstream,
        })
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    /// The address a client dials: this forwarder's id and its home relay, as [`crate::helper::Helper::dial_addr`].
    pub fn dial_addr(&self) -> EndpointAddr {
        let addr = self.endpoint().addr();
        let mut out = EndpointAddr::new(addr.id);
        if let Some(url) = addr.relay_urls().next() {
            out = out.with_relay_url(url.clone());
        }
        out
    }

    /// The clients being carried or waiting for the gateway's answer.
    pub fn flows(&self) -> usize {
        self.inner.flows().len()
    }

    /// [`Forwarder::flows`] as it changes: a flow ending sends the smaller count at once, so what waits for a client
    /// to be let go waits on this, with its own bound, in place of reading `flows` again and again.
    pub fn watch_flows(&self) -> watch::Receiver<usize> {
        self.inner.count.subscribe()
    }

    /// Packets carried so far: to the gateway, and to clients.
    pub fn carried(&self) -> (u64, u64) {
        (
            self.inner.to_gateway.load(Ordering::Relaxed),
            self.inner.to_clients.load(Ordering::Relaxed),
        )
    }

    /// Packets sent to the gateway by lane, on the session held now: as datagrams, on the stream, and dropped as
    /// too large for either; then the largest datagram that session takes.
    pub fn lanes(&self) -> ([u64; 3], Option<usize>) {
        match self.inner.up() {
            Some(up) => (up.lanes(), up.datagram_max()),
            None => ([0; 3], None),
        }
    }

    pub async fn shutdown(self) {
        self.upstream.abort();
        let _stopped = self.router.shutdown().await;
    }
}

/// Bind a client endpoint with `key` under `plan` that can also dial through a forwarder: its own [`HopCarrier`]
/// is one of its transports.
pub async fn bind_hopping(
    plan: EndpointPlan,
    key: SecretKey,
) -> Result<(Endpoint, HopCarrier), OpenError> {
    let carrier = HopCarrier::new();
    let builder = crate::builder(plan)
        .secret_key(key)
        .add_custom_transport(carrier.transport());
    let endpoint = crate::bind_gate::bind(builder)
        .await
        .map_err(|err| open_error("bind", err))?;
    Ok((endpoint, carrier))
}

/// Why a forwarder did not carry this client.
#[derive(Debug)]
pub enum HopError {
    /// The forwarder could not be reached.
    Open(OpenError),
    /// The forwarder closed the session: code 1 when the gateway said no, 7 when it was busy or did not answer.
    Closed(Option<u32>),
    /// No forwarder this device may use was found.
    NoForwarder,
}

impl fmt::Display for HopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HopError::Open(err) => write!(f, "{err}"),
            HopError::Closed(Some(code)) => write!(f, "the forwarder refused (code {code})"),
            HopError::Closed(None) => f.write_str("the forwarder's session ended"),
            HopError::NoForwarder => f.write_str("no forwarder was found"),
        }
    }
}

impl std::error::Error for HopError {}

fn code_of(conn: &Connection) -> Option<u32> {
    match conn.close_reason() {
        Some(ConnectionError::ApplicationClosed(close)) => {
            u32::try_from(close.error_code.into_inner()).ok()
        }
        _ => None,
    }
}

/// A client's live session to a forwarder. While it is held, [`Hop::gateway`] is a dialable address; dropping it
/// ends the session, and every connection riding it loses its path.
pub struct Hop {
    gateway: EndpointAddr,
    conn: Connection,
    leg: Arc<Leg>,
    pump: tokio::task::JoinHandle<()>,
}

impl Hop {
    /// The gateway, as reached through the forwarder. Dial it as any [`EndpointAddr`].
    pub fn gateway(&self) -> &EndpointAddr {
        &self.gateway
    }

    /// Packets sent to the forwarder by lane: as datagrams, on the stream, and dropped as too large for either;
    /// then the largest datagram the session takes now.
    pub fn lanes(&self) -> ([u64; 3], Option<usize>) {
        (self.leg.lanes(), self.leg.datagram_max())
    }

    /// Resolves when the forwarder's session ends, with its close code when it gave one.
    pub async fn closed(&self) -> Option<u32> {
        self.conn.closed().await;
        code_of(&self.conn)
    }
}

impl Drop for Hop {
    fn drop(&mut self) {
        self.pump.abort();
        close(&self.conn, DONE);
    }
}

/// Ask `forwarder` to carry this endpoint's sessions to `gateway`. `endpoint` must be bound with `carrier`
/// ([`bind_hopping`]). Returns once the gateway has said yes.
pub async fn through(
    endpoint: &Endpoint,
    carrier: &HopCarrier,
    forwarder: EndpointAddr,
    gateway: EndpointId,
) -> Result<Hop, HopError> {
    let conn = endpoint
        .connect(forwarder, HOP_ALPN)
        .await
        .map_err(|err| HopError::Open(open_error("hop connect", err)))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|err| HopError::Open(open_error("hop stream", err)))?;
    let leg = Arc::new(Leg::new(conn.clone(), send));
    let mut reader = LegReader::new(conn.clone(), recv);
    let open = Frame::Open {
        gateway: peer_id(gateway),
    };
    let ready = leg.frame(&open).await
        && matches!(
            tokio::time::timeout(OPEN_WAIT, reader.next()).await,
            Ok(Some(Heard::Frame(Frame::Ready)))
        );
    if !ready {
        let code = code_of(&conn);
        close(&conn, DONE);
        return Err(HopError::Closed(code));
    }
    let (mut link, mut leaving) = carrier.link();
    let addr = link.open(CLIENT_FLOW, None);
    let sending = Arc::clone(&leg);
    let pump = tokio::spawn(async move {
        loop {
            tokio::select! {
                heard = reader.next() => match heard {
                    Some(Heard::Packet { flow, whole }) => link.deliver(flow, whole),
                    // The forwarder sends no frame after `ready`: this is the end of the session.
                    _ => break,
                },
                Some(whole) = leaving.recv() => sending.carry(whole).await,
            }
        }
    });
    Ok(Hop {
        gateway: EndpointAddr::from_parts(gateway, [TransportAddr::Custom(addr)]),
        conn,
        leg,
        pump,
    })
}
