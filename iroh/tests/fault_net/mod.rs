//! The fault carrier: an in-process network for iroh endpoints, test-only.
//!
//! Endpoints bound with [`FaultNet::transport`] have no IP and no relay transport, so every packet between them
//! passes through here, below QUIC. Each packet's fate comes from the kit's fault model
//! ([`reach_kit::fault::Profile`]): lost, or delivered once or twice after a wait. QUIC above sees what a bad
//! network does: its streams are resent and its datagrams are gone.
//!
//! It is iroh's custom-transport seam, as `src/local.rs` and `src/hop.rs` use it. The technique (an in-process
//! link that drops, delays and duplicates packets from a seeded profile) is a common one for testing a transport;
//! the code is written here.
//!
//! Nothing binds a socket and nothing leaves the process. An address is a node number.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use iroh::endpoint::transports::{
    CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit,
};
use iroh::{EndpointAddr, EndpointId, TransportAddr};
use iroh_base::CustomAddr;
use reach_kit::fault::{Counts, Fate, Link, Outage, Profile};
use tokio::sync::mpsc;

/// This carrier's transport id ("vflt").
const FAULT_TRANSPORT_ID: u64 = 0x7666_6c74;

type Packet = (CustomAddr, Bytes);

struct Node {
    /// Packets on their way into this node's endpoint.
    into: mpsc::UnboundedSender<Packet>,
    /// The endpoint's end, until it binds.
    unbound: Option<mpsc::UnboundedReceiver<Packet>>,
    /// The link this node sends through.
    link: Link,
}

struct Shared {
    profile: Profile,
    started: Instant,
    nodes: Mutex<HashMap<u64, Node>>,
}

impl Shared {
    fn nodes(&self) -> MutexGuard<'_, HashMap<u64, Node>> {
        self.nodes.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One in-process network under one profile. Each node sends through its own link (its own random sequence from
/// the profile's seed).
#[derive(Clone)]
pub struct FaultNet(Arc<Shared>);

fn addr_of(node: u64) -> CustomAddr {
    CustomAddr::from_parts(FAULT_TRANSPORT_ID, &node.to_be_bytes())
}

fn node_of(addr: &CustomAddr) -> Option<u64> {
    let bytes: [u8; 8] = addr.data().try_into().ok()?;
    (addr.id() == FAULT_TRANSPORT_ID).then(|| u64::from_be_bytes(bytes))
}

impl FaultNet {
    pub fn new(profile: Profile) -> FaultNet {
        FaultNet(Arc::new(Shared {
            profile,
            started: Instant::now(),
            nodes: Mutex::default(),
        }))
    }

    /// What an endpoint's builder is given for node `node` (`add_custom_transport`). One endpoint a node.
    pub fn transport(&self, node: u64) -> Arc<dyn CustomTransport> {
        let (into, arriving) = mpsc::unbounded_channel();
        let link = self.0.profile.link(node);
        self.0.nodes().insert(
            node,
            Node {
                into,
                unbound: Some(arriving),
                link,
            },
        );
        Arc::new(Port {
            net: self.clone(),
            node,
        })
    }

    /// What a dialer dials to reach the endpoint with key `id` at node `node`: nothing but this network.
    pub fn addr(&self, id: EndpointId, node: u64) -> EndpointAddr {
        EndpointAddr::from_parts(id, [TransportAddr::Custom(addr_of(node))])
    }

    /// Lose every packet sent by any node for `len`, starting now.
    pub fn black_out(&self, len: Duration) {
        let from = self.0.started.elapsed();
        for node in self.0.nodes().values_mut() {
            node.link.add_outage(Outage { from, len });
        }
    }

    /// What node `node`'s link has done to the packets it sent.
    pub fn counts(&self, node: u64) -> Counts {
        let nodes = self.0.nodes();
        nodes
            .get(&node)
            .map(|n| n.link.counts())
            .unwrap_or_default()
    }

    /// Send one packet from `from` to `to` through `from`'s link.
    fn carry(&self, from: u64, to: u64, packet: &[u8]) {
        let mut nodes = self.0.nodes();
        let at = self.0.started.elapsed();
        let Some(fate) = nodes.get_mut(&from).map(|n| n.link.fate(at, packet.len())) else {
            return;
        };
        let (Fate::Arrives { after, copies, .. }, Some(dest)) = (fate, nodes.get(&to)) else {
            return;
        };
        let into = dest.into.clone();
        drop(nodes);
        let whole = (addr_of(from), Bytes::copy_from_slice(packet));
        let deliver = move || {
            for _ in 0..copies {
                // A node whose endpoint is gone hears nothing: lost, as on a wire.
                let _gone = into.send(whole.clone());
            }
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) if after > Duration::ZERO => {
                runtime.spawn(async move {
                    tokio::time::sleep(after).await;
                    deliver();
                });
            }
            // No wait (or no runtime to wait on): now, which also keeps packets in the order they were sent.
            _ => deliver(),
        }
    }
}

/// One node's place on the network: what its endpoint binds, and what it sends with.
struct Port {
    net: FaultNet,
    node: u64,
}

impl std::fmt::Debug for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault net node {}", self.node)
    }
}

impl CustomTransport for Port {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let mut nodes = self.net.0.nodes();
        let arriving = nodes
            .get_mut(&self.node)
            .and_then(|node| node.unbound.take())
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrInUse, "this node is bound"))?;
        let local = addr_of(self.node);
        Ok(Box::new(Bound {
            port: Arc::new(Port {
                net: self.net.clone(),
                node: self.node,
            }),
            arriving,
            addrs: n0_watcher::Watchable::new(vec![local.clone()]),
            own: local,
        }))
    }
}

struct Bound {
    port: Arc<Port>,
    arriving: mpsc::UnboundedReceiver<Packet>,
    addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
    own: CustomAddr,
}

impl std::fmt::Debug for Bound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.port.fmt(f)
    }
}

impl CustomEndpoint for Bound {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::clone(&self.port) as Arc<dyn CustomSender>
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
                    // A packet larger than the endpoint's buffer is not one an endpoint sent: lost.
                    let Some(room) = bufs[filled].get_mut(..packet.len()) else {
                        continue;
                    };
                    room.copy_from_slice(&packet);
                    metas[filled].len = packet.len();
                    metas[filled].stride = packet.len();
                    recv_infos[filled] = RecvInfo::new(from, Some(self.own.clone()));
                    filled += 1;
                }
                // The network holds a sender for as long as it lives, so the queue does not close.
                Poll::Ready(None) | Poll::Pending => break,
            }
        }
        if filled == 0 {
            return Poll::Pending;
        }
        Poll::Ready(Ok(filled))
    }
}

impl CustomSender for Port {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        node_of(addr).is_some()
    }

    /// Never an error and never pending: a packet with nowhere to go is lost. An error here would stop iroh's
    /// endpoint driver.
    fn poll_send(
        &self,
        _cx: &mut Context,
        dst: &CustomAddr,
        _src: Option<&CustomAddr>,
        transmit: &Transmit<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(to) = node_of(dst) else {
            return Poll::Ready(Ok(()));
        };
        let segment = transmit
            .segment_size
            .unwrap_or(transmit.contents.len())
            .max(1);
        for packet in transmit.contents.chunks(segment) {
            self.net.carry(self.node, to, packet);
        }
        Poll::Ready(Ok(()))
    }
}
