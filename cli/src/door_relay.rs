//! The relay door over iroh: the helper's side of `vulpine/door/1`.
//!
//! - The relay itself is its own crate, `door-relay` ([`DoorRelay`], re-exported here): a paired
//!   device with a public address that listens on the doors' UDP ports, holds one session to the gateway's
//!   helper, and passes every packet a browser sends to it, untouched. [`spawn`] runs one on this crate's endpoint
//!   plan.
//! - [`DoorRelayServer`] is the helper's side. For each flow the relay opens it holds one UDP socket on the helper's
//!   own machine and passes the flow's packets between it and the home door of that kind.
//! - A flow whose session passed the hello with a paired key is vouched for ([`Hub::vouch`]): the relay is told, and
//!   no unpaired sender's flow takes its place there. A relay that did not say it reads that frame is not sent it.
//! - [`Hub`] is what the helper and its doors share: where each home door listens on loopback, and the local
//!   addresses of the relayed flows ([`reach_core::door_relay::Relayed`]), by which a door marks a session
//!   `door-relay`.
//!
//! The accept rule runs before any of this ([`crate::helper::Gate`]): the relay's key is paired, its row grants
//! `door` and nothing else, and it is attested. Revoking that row closes the relay's session, and nothing more is
//! carried.
//!
//! No key and no address is logged, and none is put into an error but what iroh's own words may name.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use reach_core::close::REFUSED;
use reach_core::door_relay::{plain, Frame, Relayed, FLOWS_MAX, IDLE_MS};
use reach_door_relay::leg::{Leg, Reader, Stamp, READ};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::{EndpointPlan, OpenError};

pub use reach_core::door_relay::Kind;
pub use reach_core::roles::DOOR_ALPN;
pub use reach_door_relay::DoorRelay;

/// A relay on an endpoint bound with `key` under `plan` ([`DoorRelay::spawn_on`]): it listens on each address of
/// `listen` (UDP) and keeps a `vulpine/door/1` session to `gateway`. The bind goes through this crate's own, so
/// it is one at a time with every other endpoint of the process.
pub async fn spawn(
    key: SecretKey,
    plan: EndpointPlan,
    gateway: EndpointAddr,
    listen: &[(Kind, SocketAddr)],
) -> Result<DoorRelay, OpenError> {
    let endpoint = crate::bind_with_key(plan, key).await?;
    DoorRelay::spawn_on(endpoint, gateway, listen).await
}

/// Serve `vulpine/door/1` from the helper `options` will spawn: the handler joins `options.served`, and the hub it
/// shares with the doors comes back for [`crate::door::Doors::start`]. Not called (the default, the rollback):
/// `vulpine/door/1` is refused at the handshake.
pub fn serve(options: &mut crate::helper::HelperOptions) -> Hub {
    let hub = Hub::default();
    options.served.push(crate::helper::Served::new(
        DOOR_ALPN,
        DoorRelayServer::new(hub.clone()),
    ));
    hub
}

/// What a door registers to hear that a relayed flow ended, by the flow's local address.
pub type Ended = Arc<dyn Fn(&SocketAddr) + Send + Sync>;

/// The most flows one relay key holds over all its connections (two sessions' worth): [`FLOWS_MAX`] bounds only one
/// connection, and a paired relay can open connections without end.
pub const FLOWS_PER_RELAY: usize = 2 * FLOWS_MAX;
/// The most relayed flows the helper holds over every relay: each binds a loopback socket and a task, and macOS
/// starts a process with 256 file descriptors.
pub const FLOWS_TOTAL: usize = 192;

/// One carried flow's admitted sessions, and the way to its relay's session.
struct Carried {
    flow: u32,
    /// How many admitted sessions ride the flow now. The lock is held while the relay is told, so what it hears is
    /// in order.
    sessions: Mutex<usize>,
    tell: mpsc::UnboundedSender<(u32, bool)>,
}

/// An admitted session on a relayed flow, for as long as it is held ([`Hub::vouch`]).
#[must_use = "dropping it tells the relay the session ended"]
pub struct Vouched(Arc<Carried>);

impl Vouched {
    fn new(carried: Arc<Carried>) -> Self {
        {
            let mut sessions = carried
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *sessions += 1;
            if *sessions == 1 {
                let _told = carried.tell.send((carried.flow, true));
            }
        }
        Vouched(carried)
    }
}

impl Drop for Vouched {
    fn drop(&mut self) {
        let mut sessions = self
            .0
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *sessions = sessions.saturating_sub(1);
        if *sessions == 0 {
            let _told = self.0.tell.send((self.0.flow, false));
        }
    }
}

#[derive(Default)]
struct HubInner {
    /// Where each home door listens, on this machine.
    doors: Mutex<HashMap<Kind, SocketAddr>>,
    relayed: Relayed,
    /// The same flows by the local address the door sees.
    carried: Mutex<HashMap<SocketAddr, Arc<Carried>>>,
    /// Flows held now, by relay key ([`Hub::take`]).
    held: Mutex<HashMap<EndpointId, usize>>,
    /// Run after a flow ended ([`Hub::on_end`]).
    ended: Mutex<Vec<Ended>>,
    opened: AtomicU64,
    to_doors: AtomicU64,
    to_relays: AtomicU64,
}

/// What the helper's `vulpine/door/1` handler and its doors share. Cloning shares one hub.
#[derive(Clone, Default)]
pub struct Hub(Arc<HubInner>);

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hub({} flow(s))", self.flows())
    }
}

impl Hub {
    /// The local addresses of the relayed flows: a door reads it to mark a session `door-relay`.
    pub fn relayed(&self) -> Relayed {
        self.0.relayed.clone()
    }

    /// The home door of `kind` listens at `door`, an address on this machine. Flows for a kind with no door are
    /// answered `gone`.
    pub fn set_door(&self, kind: Kind, door: SocketAddr) {
        self.doors().insert(kind, door);
    }

    /// Run `hook` after a relayed flow ended, with the local address the door knew it by: a door closes the session
    /// that flow carried, which has no path left.
    pub fn on_end(&self, hook: Ended) {
        self.0
            .ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(hook);
    }

    /// A session from `from`, a relayed flow's local address, was admitted with a paired key: its relay is told, and
    /// told again when the last such session is over (the answer is dropped). None when that flow is not carried any
    /// more, and the session has no path left. Not for a pairing: any key opens one.
    pub fn vouch(&self, from: &SocketAddr) -> Option<Vouched> {
        let carried = self.carried_flows().get(&plain(from)).cloned()?;
        Some(Vouched::new(carried))
    }

    fn carried_flows(&self) -> std::sync::MutexGuard<'_, HashMap<SocketAddr, Arc<Carried>>> {
        self.0
            .carried
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn ended(&self, from: &SocketAddr) {
        let hooks = self
            .0
            .ended
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for hook in hooks {
            hook(from);
        }
    }

    /// No door is served any more: every new flow is answered `gone`.
    pub fn clear_doors(&self) {
        self.doors().clear();
    }

    fn doors(&self) -> std::sync::MutexGuard<'_, HashMap<Kind, SocketAddr>> {
        self.0.doors.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One more flow for `relay`, or false when that key holds [`FLOWS_PER_RELAY`] or the hub [`FLOWS_TOTAL`].
    /// Every `true` is paired with one [`Hub::give`].
    pub fn take(&self, relay: EndpointId) -> bool {
        let mut held = self.0.held.lock().unwrap_or_else(PoisonError::into_inner);
        if held.values().sum::<usize>() >= FLOWS_TOTAL {
            return false;
        }
        let mine = held.entry(relay).or_insert(0);
        if *mine >= FLOWS_PER_RELAY {
            return false;
        }
        *mine += 1;
        true
    }

    /// A flow `relay` held ended.
    pub fn give(&self, relay: EndpointId) {
        let mut held = self.0.held.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mine) = held.get_mut(&relay) {
            *mine = mine.saturating_sub(1);
            if *mine == 0 {
                held.remove(&relay);
            }
        }
    }

    /// The flows carried now, over every relay.
    pub fn flows(&self) -> usize {
        self.0.relayed.len()
    }

    /// The flows opened so far.
    pub fn opened(&self) -> u64 {
        self.0.opened.load(Ordering::Relaxed)
    }

    /// Packets carried so far: to the home doors, and back to relays.
    pub fn carried(&self) -> (u64, u64) {
        (
            self.0.to_doors.load(Ordering::Relaxed),
            self.0.to_relays.load(Ordering::Relaxed),
        )
    }
}

/// What a flow's tasks tell the session loop: the flow went idle, or its admitted sessions began or ended.
#[derive(Clone)]
struct Said {
    idle: mpsc::UnboundedSender<u32>,
    admitted: mpsc::UnboundedSender<(u32, bool)>,
}

/// One flow at the helper: its socket toward the home door, and the task that reads the door's answers.
struct Flow {
    relay: EndpointId,
    socket: Arc<UdpSocket>,
    local: SocketAddr,
    seen: Arc<Stamp>,
    down: JoinHandle<()>,
}

/// The helper's handler for `vulpine/door/1`.
#[derive(Debug, Clone)]
pub struct DoorRelayServer {
    hub: Hub,
}

impl DoorRelayServer {
    pub fn new(hub: Hub) -> Self {
        DoorRelayServer { hub }
    }

    /// A socket of this machine's own toward the home door of `kind`, and the task that carries the door's answers
    /// back. None when the session is full or no such door is served.
    async fn open(
        &self,
        flow: u32,
        kind: Kind,
        held: usize,
        relay: EndpointId,
        leg: &Arc<Leg>,
        said: &Said,
    ) -> Option<Flow> {
        if held >= FLOWS_MAX {
            return None;
        }
        let door = self.hub.doors().get(&kind).copied()?;
        if !self.hub.take(relay) {
            return None;
        }
        let bound = async {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
            socket.connect(door).await.ok()?;
            let local = socket.local_addr().ok()?;
            Some((socket, local))
        };
        let Some((socket, local)) = bound.await else {
            self.hub.give(relay);
            return None;
        };
        // Before the flow's first packet leaves: the door marks the session by the address it arrives from.
        self.hub.0.relayed.add(&local);
        self.hub.carried_flows().insert(
            plain(&local),
            Arc::new(Carried {
                flow,
                sessions: Mutex::new(0),
                tell: said.admitted.clone(),
            }),
        );
        self.hub.0.opened.fetch_add(1, Ordering::Relaxed);
        let socket = Arc::new(socket);
        let seen = Arc::new(Stamp::now());
        let down = tokio::spawn(down(
            flow,
            Arc::clone(&socket),
            Arc::clone(leg),
            Arc::clone(&seen),
            said.idle.clone(),
            self.hub.clone(),
        ));
        Some(Flow {
            relay,
            socket,
            local,
            seen,
            down,
        })
    }

    fn end(&self, flow: Flow) {
        flow.down.abort();
        self.hub.0.relayed.remove(&flow.local);
        self.hub.carried_flows().remove(&plain(&flow.local));
        self.hub.give(flow.relay);
        self.hub.ended(&flow.local);
    }
}

/// Carry the home door's answers for `flow` back to the relay, until the flow has been idle both ways for
/// [`IDLE_MS`].
async fn down(
    flow: u32,
    socket: Arc<UdpSocket>,
    leg: Arc<Leg>,
    seen: Arc<Stamp>,
    idle: mpsc::UnboundedSender<u32>,
    hub: Hub,
) {
    let mut buf = vec![0u8; READ];
    let tick = Duration::from_millis(IDLE_MS / 4);
    loop {
        match tokio::time::timeout(tick, socket.recv(&mut buf)).await {
            Ok(Ok(n)) => {
                seen.touch();
                hub.0.to_relays.fetch_add(1, Ordering::Relaxed);
                leg.carry(flow, &buf[..n]).await;
            }
            // The door's port answered "nothing here" (it is restarting): wait, never spin.
            Ok(Err(_)) => tokio::time::sleep(Duration::from_millis(50)).await,
            Err(_) => {}
        }
        if seen.idle_ms() >= IDLE_MS {
            let _told = idle.send(flow);
            return;
        }
    }
}

impl ProtocolHandler for DoorRelayServer {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // A stream is announced by its first bytes. A relay writes at once that it reads `admitted`; one that does not
        // writes nothing until its first flow, which may be hours away: this waits as long as the session lives.
        let Ok((send, recv)) = conn.accept_bi().await else {
            return Ok(());
        };
        let leg = Leg::new(conn.clone(), send);
        let mut reader = Reader::new(conn.clone(), recv);
        let (idle, mut idled) = mpsc::unbounded_channel::<u32>();
        let (admitted, mut vouched) = mpsc::unbounded_channel::<(u32, bool)>();
        let said = Said { idle, admitted };
        // Whether this relay reads `admitted`: it says so before its first flow, and one that did not would close the
        // session on a frame it does not know.
        let mut reads_admitted = false;
        let mut flows: HashMap<u32, Flow> = HashMap::new();
        // A flow number is never used twice: each open names a larger one.
        let mut last: Option<u32> = None;
        loop {
            tokio::select! {
                heard = reader.next() => match heard {
                    Some(Frame::Open { flow, kind }) => {
                        if last.is_some_and(|last| flow <= last) {
                            conn.close(VarInt::from_u32(REFUSED), b"door");
                            break;
                        }
                        last = Some(flow);
                        match self.open(flow, kind, flows.len(), conn.remote_id(), &leg, &said).await {
                            Some(opened) => {
                                flows.insert(flow, opened);
                            }
                            None => if !leg.frame(&Frame::Gone { flow }).await {
                                break;
                            },
                        }
                    }
                    Some(Frame::Gone { flow }) => if let Some(gone) = flows.remove(&flow) {
                        self.end(gone);
                    },
                    Some(frame) if frame.is_reads_admitted() => reads_admitted = true,
                    // Not a relay's to send.
                    Some(Frame::Admitted { .. }) => {
                        conn.close(VarInt::from_u32(REFUSED), b"door");
                        break;
                    }
                    // A packet of a flow this side does not hold (it was just closed, or never opened) is lost.
                    Some(Frame::Packet { flow, bytes }) => if let Some(held) = flows.get(&flow) {
                        held.seen.touch();
                        self.hub.0.to_doors.fetch_add(1, Ordering::Relaxed);
                        // A full socket buffer is a lost packet, as on any path.
                        let _lost = held.socket.try_send(&bytes);
                    },
                    None => break,
                },
                Some((flow, on)) = vouched.recv() => {
                    if reads_admitted
                        && flows.contains_key(&flow)
                        && !leg.frame(&Frame::Admitted { flow, on }).await
                    {
                        break;
                    }
                }
                Some(flow) = idled.recv() => if let Some(gone) = flows.remove(&flow) {
                    self.end(gone);
                    if !leg.frame(&Frame::Gone { flow }).await {
                        break;
                    }
                },
            }
        }
        for (_, flow) in flows.drain() {
            self.end(flow);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The relay hears of a flow's first admitted session and of its last one's end, not of those between, and a flow
    /// that is gone vouches for nothing.
    #[test]
    fn a_relay_is_told_when_a_flow_first_carries_an_admitted_session_and_when_the_last_ends() {
        let hub = Hub::default();
        let (tell, mut told) = mpsc::unbounded_channel();
        let local: SocketAddr = "127.0.0.1:50123".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:50123".parse().unwrap();
        assert!(hub.vouch(&local).is_none());
        hub.carried_flows().insert(
            local,
            Arc::new(Carried {
                flow: 7,
                sessions: Mutex::new(0),
                tell,
            }),
        );
        let first = hub.vouch(&mapped).expect("the flow is carried");
        let second = hub.vouch(&local).expect("the flow is carried");
        assert_eq!(told.try_recv(), Ok((7, true)));
        drop(first);
        assert!(told.try_recv().is_err(), "one session is still on it");
        hub.carried_flows().remove(&local);
        assert!(hub.vouch(&local).is_none());
        drop(second);
        assert_eq!(told.try_recv(), Ok((7, false)));
    }

    #[test]
    fn one_relay_key_cannot_hold_more_than_its_share_or_starve_the_others() {
        // Connections beyond the first add flows only up to the key's cap, and the hub's total stands.
        let hub = Hub::default();
        let greedy = SecretKey::generate().public();
        let taken = (0..FLOWS_TOTAL).take_while(|_| hub.take(greedy)).count();
        assert_eq!(taken, FLOWS_PER_RELAY);
        // Another relay is unaffected until the total is reached.
        let other = SecretKey::generate().public();
        assert!(hub.take(other));
        let rest = FLOWS_TOTAL - FLOWS_PER_RELAY - 1;
        let third = SecretKey::generate().public();
        assert_eq!((0..rest).filter(|_| hub.take(third)).count(), rest);
        assert!(!hub.take(SecretKey::generate().public()), "the total holds");
        // Ending flows frees room, for the key that held them.
        hub.give(greedy);
        assert!(hub.take(greedy));
        assert!(!hub.take(greedy));
    }
}
