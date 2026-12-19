//! Reach through a paired device: the carrier.
//!
//! A client with no route to its gateway reaches it through a **forwarder**. The client's connection to the gateway
//! is an ordinary iroh connection (QUIC and TLS prove the client's key to the gateway and seal every byte), and its
//! packets travel on a carrier of our own: iroh's custom-transport seam, as [`crate::local`] uses it, whose
//! "wire" is a pair of ordinary reach sessions on `vulpine/hop/1`.
//!
//! - [`HopCarrier`] is that carrier. An endpoint bound with [`HopCarrier::transport`] can send to, and hear from,
//!   a [`hop address`](is_hop): one session (a link) and one flow on it.
//! - **The client** ([`through`]) opens a hop session to the forwarder and gets the gateway's address on the
//!   carrier; dialing that address is all a route needs.
//! - **The forwarder** ([`Forwarder`]) holds one hop session to the gateway and accepts hop sessions from clients.
//!   It asks the gateway before it carries a key, then moves packets by flow number. It reads none: it has no key
//!   that could.
//! - **The gateway's helper** ([`HopServer`]) answers by its paired list ([`reach_core::hop::may_carry`]) and feeds
//!   what arrives into its own endpoint. The accept rule then sees the client's own key, and refuses a carried
//!   connection whose key is not the one the forwarder asked about.
//!
//! - **Which forwarders, and where** is [`list`]: the gateway hands a client its forwarders' keys, the client keeps
//!   them, and a browse of the local network supplies an address.
//!
//! A packet is handled as one buffer, `flow | packet`, from the session it arrived on to the session it leaves on.
//! Nothing here logs: a flow is a number, and a key or an address never reaches a line of text.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};

use bytes::{BufMut, Bytes, BytesMut};
use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{EndpointId, TransportAddr};
use iroh_base::CustomAddr;
use reach_core::hop::{self as wire, Frame, Lane, FLOW_BYTES};
use tokio::sync::mpsc;

/// The forwarding ALPN.
pub use reach_core::roles::HOP_ALPN;

#[path = "hop_forward.rs"]
mod forward;
#[path = "hop_gateway.rs"]
mod gateway;
#[path = "hop_list.rs"]
pub mod list;

pub use forward::{bind_hopping, through, Forwarder, Hop, HopError, Quirks};
pub use gateway::HopServer;

/// The custom-transport id hop addresses carry (unregistered, as [`crate::local::LOCAL_TRANSPORT_ID`] is).
pub const HOP_TRANSPORT_ID: u64 = 0x7668_6f70; // "vhop"

/// The path word a session through a forwarder reports.
pub const VIA: &str = reach_core::path::via::HOP;

/// Packets waiting for the endpoint to read them. Beyond it a packet is lost, which QUIC repairs.
const INBOUND: usize = 1024;
/// Packets waiting to leave on one session. Beyond it a packet is lost.
pub(crate) const OUTBOUND: usize = 256;
/// How long a side waits for the other's first frame, or for its stream.
pub(crate) const OPEN_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

const LINK_BYTES: usize = 8;

fn hop_addr(link: u64, flow: u32) -> CustomAddr {
    let mut data = [0u8; LINK_BYTES + FLOW_BYTES];
    data[..LINK_BYTES].copy_from_slice(&link.to_be_bytes());
    data[LINK_BYTES..].copy_from_slice(&flow.to_be_bytes());
    CustomAddr::from_parts(HOP_TRANSPORT_ID, &data)
}

fn parts(addr: &CustomAddr) -> Option<(u64, u32)> {
    if addr.id() != HOP_TRANSPORT_ID {
        return None;
    }
    let (link, flow) = addr.data().split_first_chunk::<LINK_BYTES>()?;
    let flow = <[u8; FLOW_BYTES]>::try_from(flow).ok()?;
    Some((u64::from_be_bytes(*link), u32::from_be_bytes(flow)))
}

/// True when `addr` is reached through a forwarder.
pub fn is_hop(addr: &TransportAddr) -> bool {
    matches!(addr, TransportAddr::Custom(custom) if custom.id() == HOP_TRANSPORT_ID)
}

/// `flow | packet` with its flow number replaced: in place when the buffer is ours alone, else copied once.
pub(crate) fn retag(whole: Bytes, flow: u32) -> Bytes {
    match whole.try_into_mut() {
        Ok(mut own) if own.len() >= FLOW_BYTES => {
            own[..FLOW_BYTES].copy_from_slice(&flow.to_be_bytes());
            own.freeze()
        }
        Ok(short) => short.freeze(),
        Err(shared) => Bytes::from(wire::datagram(
            flow,
            shared.get(FLOW_BYTES..).unwrap_or_default(),
        )),
    }
}

struct LinkEntry {
    out: mpsc::Sender<Bytes>,
    /// The open flows, each with the key the gateway was asked about (None on a client, which asks nothing).
    flows: HashMap<u32, Option<EndpointId>>,
}

struct Shared {
    into_endpoint: mpsc::Sender<(CustomAddr, Bytes)>,
    /// The endpoint's end of the queue, until the endpoint binds.
    unbound: Mutex<Option<mpsc::Receiver<(CustomAddr, Bytes)>>>,
    links: Mutex<HashMap<u64, LinkEntry>>,
    next_link: AtomicU64,
    checked: AtomicU64,
    refused: AtomicU64,
}

impl Shared {
    fn links(&self) -> std::sync::MutexGuard<'_, HashMap<u64, LinkEntry>> {
        self.links.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The carrier whose packets ride hop sessions. Cloning shares one carrier; one endpoint binds it, once.
#[derive(Clone)]
pub struct HopCarrier(Arc<Shared>);

impl fmt::Debug for HopCarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HopCarrier")
    }
}

impl Default for HopCarrier {
    fn default() -> Self {
        Self::new()
    }
}

impl HopCarrier {
    pub fn new() -> Self {
        let (into_endpoint, unbound) = mpsc::channel(INBOUND);
        HopCarrier(Arc::new(Shared {
            into_endpoint,
            unbound: Mutex::new(Some(unbound)),
            links: Mutex::new(HashMap::new()),
            next_link: AtomicU64::new(1),
            checked: AtomicU64::new(0),
            refused: AtomicU64::new(0),
        }))
    }

    /// What an endpoint's builder is given (`add_custom_transport`).
    pub fn transport(&self) -> Arc<dyn CustomTransport> {
        Arc::new(self.clone())
    }

    /// How many connections the accept rule saw arrive through a forwarder with the key that forwarder asked about.
    pub fn checked(&self) -> u64 {
        self.0.checked.load(Ordering::Relaxed)
    }

    /// How many it refused: a key the forwarder did not ask about, or a hop session inside a hop.
    pub fn refused(&self) -> u64 {
        self.0.refused.load(Ordering::Relaxed)
    }

    /// The flows open across every session.
    pub fn flows(&self) -> usize {
        self.0.links().values().map(|link| link.flows.len()).sum()
    }

    /// A new link: one hop session's packets. Its receiver yields what the endpoint sends to the link's flows.
    pub(crate) fn link(&self) -> (Link, mpsc::Receiver<Bytes>) {
        let id = self.0.next_link.fetch_add(1, Ordering::Relaxed);
        let (out, leaving) = mpsc::channel(OUTBOUND);
        self.0.links().insert(
            id,
            LinkEntry {
                out,
                flows: HashMap::new(),
            },
        );
        let link = Link {
            carrier: self.clone(),
            id,
            open: Vec::new(),
        };
        (link, leaving)
    }

    /// The gateway's accept rule for one connection (called by [`crate::helper::Gate`]): true when it arrived
    /// through a forwarder and must be refused. A flow carries the one key its forwarder asked about, so a forwarder
    /// granted one label cannot bring in another; and no hop session is carried inside a hop.
    pub(crate) fn refuses(&self, conn: &Connection) -> bool {
        let remote = conn.remote_id();
        let mut carried = false;
        for path in conn.paths().iter() {
            let TransportAddr::Custom(addr) = path.remote_addr() else {
                continue;
            };
            let Some((link, flow)) = parts(addr) else {
                continue;
            };
            carried = true;
            let asked = self
                .0
                .links()
                .get(&link)
                .and_then(|entry| entry.flows.get(&flow).copied());
            if asked != Some(Some(remote)) {
                self.0.refused.fetch_add(1, Ordering::Relaxed);
                return true;
            }
        }
        if carried && conn.alpn() == HOP_ALPN {
            self.0.refused.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        if carried {
            self.0.checked.fetch_add(1, Ordering::Relaxed);
        }
        false
    }
}

/// One hop session on a carrier, held by the task that pumps it. Dropping it closes its flows.
pub(crate) struct Link {
    carrier: HopCarrier,
    id: u64,
    open: Vec<u32>,
}

impl Link {
    /// Open `flow` for packets, for `key` (the key a gateway was asked about). Returns the address the endpoint
    /// knows the far side by.
    pub(crate) fn open(&mut self, flow: u32, key: Option<EndpointId>) -> CustomAddr {
        if let Some(entry) = self.carrier.0.links().get_mut(&self.id) {
            entry.flows.insert(flow, key);
        }
        if !self.open.contains(&flow) {
            self.open.push(flow);
        }
        hop_addr(self.id, flow)
    }

    pub(crate) fn close(&mut self, flow: u32) {
        if let Some(entry) = self.carrier.0.links().get_mut(&self.id) {
            entry.flows.remove(&flow);
        }
        self.open.retain(|open| *open != flow);
    }

    pub(crate) fn flows(&self) -> usize {
        self.open.len()
    }

    /// Hand one arrived packet (`flow | packet`) to the endpoint. A packet for a flow that is not open, or one the
    /// endpoint has no room for, is lost.
    pub(crate) fn deliver(&self, flow: u32, whole: Bytes) {
        if self.open.contains(&flow) && whole.len() > FLOW_BYTES {
            let packet = whole.slice(FLOW_BYTES..);
            let _lost = self
                .carrier
                .0
                .into_endpoint
                .try_send((hop_addr(self.id, flow), packet));
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.carrier.0.links().remove(&self.id);
    }
}

impl CustomTransport for HopCarrier {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let arriving = self
            .0
            .unbound
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "this hop carrier is bound"))?;
        // An address of our own that is no flow: it is announced, and nothing can be sent to it.
        let local = CustomAddr::from_parts(HOP_TRANSPORT_ID, &[0]);
        Ok(Box::new(HopEndpoint {
            carrier: self.clone(),
            arriving,
            addrs: n0_watcher::Watchable::new(vec![local.clone()]),
            own: local,
        }))
    }
}

struct HopEndpoint {
    carrier: HopCarrier,
    arriving: mpsc::Receiver<(CustomAddr, Bytes)>,
    addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
    own: CustomAddr,
}

impl fmt::Debug for HopEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HopEndpoint")
    }
}

impl CustomEndpoint for HopEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(self.carrier.clone())
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let slots = bufs.len().min(metas.len()).min(recv_infos.len());
        let mut filled = 0;
        while filled < slots {
            match self.arriving.poll_recv(cx) {
                Poll::Ready(Some((from, packet))) => {
                    // A packet larger than the endpoint's buffer is not one this carrier produced: lost.
                    let Some(room) = bufs[filled].get_mut(..packet.len()) else {
                        continue;
                    };
                    room.copy_from_slice(&packet);
                    metas[filled].len = packet.len();
                    metas[filled].stride = packet.len();
                    recv_infos[filled] = RecvInfo::new(from, Some(self.own.clone()));
                    filled += 1;
                }
                // The carrier holds a sender for as long as this endpoint lives, so the queue never closes.
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        if filled == 0 {
            return Poll::Pending;
        }
        Poll::Ready(Ok(filled))
    }
}

impl CustomSender for HopCarrier {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        parts(addr).is_some()
    }

    /// Never an error and never pending: a packet for a flow that is gone, or a session with no room, is lost, as
    /// on a wire. An error here would stop iroh's endpoint driver.
    fn poll_send(
        &self,
        _cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some((link, flow)) = parts(dst) else {
            return Poll::Ready(Ok(()));
        };
        let links = self.0.links();
        let Some(entry) = links.get(&link).filter(|e| e.flows.contains_key(&flow)) else {
            return Poll::Ready(Ok(()));
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for packet in transmit.contents.chunks(segment) {
            let mut whole = BytesMut::with_capacity(FLOW_BYTES + packet.len());
            whole.put_u32(flow);
            whole.put_slice(packet);
            let _lost = entry.out.try_send(whole.freeze());
        }
        Poll::Ready(Ok(()))
    }
}

/// One hop session's sending side: its control stream and its datagrams.
pub(crate) struct Leg {
    conn: Connection,
    control: tokio::sync::Mutex<SendStream>,
    /// Packets sent as datagrams, sent on the stream, and dropped as too large for either.
    lanes: [AtomicU64; 3],
    /// Tests only: treat the session's datagrams as no larger than this ([`Leg::capped`]).
    cap: Option<usize>,
}

impl Leg {
    pub(crate) fn new(conn: Connection, control: SendStream) -> Self {
        Leg {
            conn,
            control: tokio::sync::Mutex::new(control),
            lanes: [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
            cap: None,
        }
    }

    /// A leg whose datagrams are treated as at most `cap` bytes: how a test stands in for a session that has not
    /// measured a larger packet size yet.
    pub(crate) fn capped(mut self, cap: Option<usize>) -> Self {
        self.cap = cap;
        self
    }

    /// Packets by lane so far: datagram, stream, dropped.
    pub(crate) fn lanes(&self) -> [u64; 3] {
        [0, 1, 2].map(|lane| self.lanes[lane].load(Ordering::Relaxed))
    }

    /// The largest datagram this session takes now.
    pub(crate) fn datagram_max(&self) -> Option<usize> {
        let max = self.conn.max_datagram_size()?;
        Some(self.cap.map_or(max, |cap| cap.min(max)))
    }

    /// Write one control frame. False when the session is over.
    pub(crate) async fn frame(&self, frame: &Frame) -> bool {
        let Some(bytes) = frame.encode() else {
            return false;
        };
        self.control.lock().await.write_all(&bytes).await.is_ok()
    }

    /// Send one packet (`flow | packet`) by the contract's rule: a datagram when it fits, the control stream when
    /// it must, dropped when it is a probe too large for either.
    pub(crate) async fn carry(&self, whole: Bytes) {
        let Some((flow, packet)) = wire::split(&whole) else {
            return;
        };
        match wire::lane(packet.len(), self.datagram_max()) {
            // A datagram the session cannot take after all (its size just shrank, it is closing) is a lost packet.
            Lane::Datagram => {
                self.lanes[0].fetch_add(1, Ordering::Relaxed);
                let _lost = self.conn.send_datagram(whole);
            }
            Lane::Stream => {
                self.lanes[1].fetch_add(1, Ordering::Relaxed);
                let frame = Frame::Packet {
                    flow,
                    bytes: packet.to_vec(),
                };
                self.frame(&frame).await;
            }
            Lane::Drop => {
                self.lanes[2].fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// What one hop session said next.
pub(crate) enum Heard {
    /// A control frame that is not a packet.
    Frame(Frame),
    /// One packet, `flow | packet`, whichever lane it came by.
    Packet { flow: u32, whole: Bytes },
}

/// One hop session's receiving side.
pub(crate) struct LegReader {
    conn: Connection,
    control: RecvStream,
    held: Vec<u8>,
}

impl LegReader {
    pub(crate) fn new(conn: Connection, control: RecvStream) -> Self {
        LegReader {
            conn,
            control,
            held: Vec::new(),
        }
    }

    /// The next frame or packet; None when the session ended or sent bytes that are no frame. Cancel-safe: a frame
    /// half read stays held.
    pub(crate) async fn next(&mut self) -> Option<Heard> {
        loop {
            match Frame::take(&self.held) {
                Ok(Some((frame, used))) => {
                    self.held.drain(..used);
                    return Some(match frame {
                        Frame::Packet { flow, bytes } => Heard::Packet {
                            flow,
                            whole: Bytes::from(wire::datagram(flow, &bytes)),
                        },
                        other => Heard::Frame(other),
                    });
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            let mut buf = [0u8; 2048];
            tokio::select! {
                read = self.control.read(&mut buf) => match read {
                    Ok(Some(n)) => self.held.extend_from_slice(&buf[..n]),
                    _ => return None,
                },
                datagram = self.conn.read_datagram() => match datagram {
                    Ok(whole) => {
                        // A datagram too short to hold a packet is skipped: it is no frame boundary to lose.
                        if let Some((flow, _)) = wire::split(&whole) {
                            return Some(Heard::Packet { flow, whole });
                        }
                    }
                    Err(_) => return None,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hop_address_round_trips_its_link_and_flow() {
        let addr = hop_addr(0x0102_0304_0506_0708, 9);
        assert_eq!(parts(&addr), Some((0x0102_0304_0506_0708, 9)));
        assert!(is_hop(&TransportAddr::Custom(addr)));
        // Our own announced address is no flow, and another transport's address is not ours.
        assert_eq!(parts(&CustomAddr::from_parts(HOP_TRANSPORT_ID, &[0])), None);
        let other = CustomAddr::from_parts(crate::local::LOCAL_TRANSPORT_ID, &[0; 12]);
        assert_eq!(parts(&other), None);
        assert!(!is_hop(&TransportAddr::Custom(other)));
    }

    #[test]
    fn a_packet_is_retagged_whether_or_not_its_buffer_is_shared() {
        let own = Bytes::from(wire::datagram(0, b"sealed"));
        assert_eq!(retag(own, 7), Bytes::from(wire::datagram(7, b"sealed")));
        let shared = Bytes::from(wire::datagram(0, b"sealed"));
        let _other = shared.clone();
        assert_eq!(retag(shared, 7), Bytes::from(wire::datagram(7, b"sealed")));
    }

    #[tokio::test]
    async fn a_link_carries_only_its_open_flows_and_closes_them_when_it_drops() {
        let carrier = HopCarrier::new();
        let mut arriving = carrier.0.unbound.lock().unwrap().take().unwrap();
        let (mut link, _leaving) = carrier.link();
        link.deliver(3, Bytes::from(wire::datagram(3, b"early")));
        assert!(arriving.try_recv().is_err(), "a flow that is not open");
        let addr = link.open(3, None);
        link.deliver(3, Bytes::from(wire::datagram(3, b"sealed")));
        let (from, packet) = arriving.try_recv().unwrap();
        assert_eq!((from, &packet[..]), (addr, &b"sealed"[..]));
        assert_eq!((carrier.flows(), link.flows()), (1, 1));
        link.close(3);
        link.deliver(3, Bytes::from(wire::datagram(3, b"late")));
        assert!(arriving.try_recv().is_err(), "a closed flow");
        link.open(4, None);
        drop(link);
        assert_eq!(carrier.flows(), 0);
    }

    /// The bounded stand-in for a Kani proof (Kani cannot build this crate's iroh graph): a hop
    /// address is read back as its link and flow for every sampled pair, an address of any other length or transport
    /// is no flow, and a retag changes the flow and nothing else, for every short length, owned or shared.
    #[test]
    fn prop_hop_addresses_and_retags_keep_their_link_flow_and_packet() {
        let mut state = 0x5eed_0021_2026_1210u64;
        let mut next = || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        for _ in 0..4096 {
            let (link, flow) = (next(), next() as u32);
            assert_eq!(parts(&hop_addr(link, flow)), Some((link, flow)));
        }
        for len in 0..=32usize {
            let data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let ours = CustomAddr::from_parts(HOP_TRANSPORT_ID, &data);
            assert_eq!(
                parts(&ours).is_some(),
                len == LINK_BYTES + FLOW_BYTES,
                "{len} bytes"
            );
            let other = CustomAddr::from_parts(HOP_TRANSPORT_ID + 1, &data);
            assert_eq!(parts(&other), None);
        }
        for len in 0..=16usize {
            let whole: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let flow = next() as u32;
            let want = if len >= FLOW_BYTES {
                Bytes::from(wire::datagram(flow, &whole[FLOW_BYTES..]))
            } else {
                Bytes::from(whole.clone())
            };
            let owned = retag(Bytes::from(whole.clone()), flow);
            if len >= FLOW_BYTES {
                assert_eq!(owned, want, "owned, {len} bytes");
            } else {
                // Too short for a flow number: returned as it came, or, when `bytes` cannot hand the buffer back
                // as ours (an empty `Vec` becomes its static empty buffer), copied as a flow number and no packet.
                assert!(
                    owned == want || owned == wire::datagram(flow, &[]),
                    "owned, {len} bytes: {owned:?}"
                );
            }
            let shared = Bytes::from(whole.clone());
            let _held = shared.clone();
            let got = retag(shared, flow);
            if len >= FLOW_BYTES {
                assert_eq!(got, want, "shared, {len} bytes");
            } else {
                // A shared buffer too short for a flow number is copied as a flow number and no packet.
                assert_eq!(
                    got,
                    Bytes::from(wire::datagram(flow, &[])),
                    "shared, {len} bytes"
                );
            }
        }
    }
}
