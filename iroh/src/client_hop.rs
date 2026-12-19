//! A paired client's route through a forwarder.
//!
//! [`HopRoute`] is a [`Route`] a client registers beside its [`PairedRoute`], after it or at a stagger
//! (`reach_client::Routes::with_after`): it asks the forwarders it knows to carry it and opens the session through
//! the first that does.
//!
//! - **Which forwarders** is what the gateway told the client while it could reach it
//!   ([`PairedRoute::ask_forwarders`]), kept in the record folder ([`RecordStore::save_forwarders`]).
//! - **Where they are** is what a browse of the local network found ([`HopRoute::found`]): a record is matched to a
//!   kept key by its public tag, and only its addresses on a local network are dialed.
//! - **An endpoint of its own, with no relay.** Each connect binds one for the client's key, with the IP transport
//!   and the hop carrier; the session holds it and closes it when dropped. The process's one endpoint per key
//!   ([`crate::shared`]) is a rule about the relay: two endpoints of one key take the key's relay link from each
//!   other. This one names no relay, so it takes nothing from the paired route's, and the paired route's redial
//!   (which replaces its endpoint) cannot end a hop that races it. A relay-only plan has no hop route.
//!
//! No key or address is logged or formatted into an error.

use std::sync::{Mutex, PoisonError};

use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, RelayMap};
use reach_core::path::route::HOP;
use reach_core::session::{
    BoxFuture, Bytes, Caps, DatagramError, Ended, Found, Pipe, RecvPipe, Route, SendPipe, Session,
};
use reach_core::PeerId;

use super::{Gateway, Key, Mark, PairedRoute, Plan, RecordStore};
use crate::attest::peer_id;
pub use crate::hop::list::FORWARDERS_FILE;
use crate::hop::{bind_hopping, list, Hop};
use crate::pairing::StoreError;
use crate::session::{endpoint_id, IrohSession};
use crate::{path_report, EndpointPlan, OpenError, PathReport};

impl RecordStore {
    /// Keep `forwarders` as the devices that may carry this client, replacing what was kept.
    pub fn save_forwarders(&self, forwarders: &[PeerId]) -> Result<(), StoreError> {
        let ids: Vec<_> = forwarders.iter().filter_map(endpoint_id).collect();
        list::save(&self.0, &ids)
    }

    /// The forwarders this client kept; empty when it never asked.
    pub fn forwarders(&self) -> Result<Vec<PeerId>, StoreError> {
        Ok(list::kept(&self.0)?.into_iter().map(peer_id).collect())
    }
}

impl PairedRoute {
    /// Ask the gateway, on the endpoint this route dialed with, which forwarders may carry this client. Call it
    /// while a link is up; an error when the route has not dialed yet, or the gateway does not answer (its helper
    /// has `hop` off).
    pub async fn ask_forwarders(&self) -> Result<Vec<PeerId>, OpenError> {
        let endpoint = self.state().endpoint.as_ref().map(|(e, _)| e.clone());
        let endpoint = endpoint.ok_or_else(|| OpenError::new(HOP, "forwarders: not dialed yet"))?;
        let ids = list::ask(&endpoint, self.gateway.0.clone()).await?;
        Ok(ids.into_iter().map(peer_id).collect())
    }
}

/// The route to a paired gateway through a forwarder. Its marks are `hop_ask`, `hop_ready` and `hop_connected`.
pub struct HopRoute {
    plan: Plan,
    key: Key,
    gateway: Gateway,
    forwarders: Vec<PeerId>,
    mark: Mark,
    located: Mutex<Vec<EndpointAddr>>,
    last: Mutex<Option<Connection>>,
}

impl HopRoute {
    /// `plan`, `key` and `gateway` are the paired route's own; `forwarders` is what the client kept.
    pub fn new(
        plan: Plan,
        key: Key,
        gateway: Gateway,
        forwarders: Vec<PeerId>,
        mark: Mark,
    ) -> Self {
        HopRoute {
            plan,
            key,
            gateway,
            forwarders,
            mark,
            located: Mutex::new(Vec::new()),
            last: Mutex::new(None),
        }
    }

    /// Take what a browse found. Returns how many kept forwarders it located; each replaces what was located
    /// before. A record proves nothing: the dial names the forwarder's whole key.
    pub fn found(&self, found: &[Found]) -> usize {
        let ids: Vec<_> = self.forwarders.iter().filter_map(endpoint_id).collect();
        let located = list::locate(&ids, found);
        let count = located.len();
        *self.located.lock().unwrap_or_else(PoisonError::into_inner) = located;
        count
    }
}

impl Route for HopRoute {
    fn kind(&self) -> &'static str {
        HOP
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move {
            let candidates = self
                .located
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if candidates.is_empty() {
                return Err(OpenError::new(HOP, "no forwarder was found"));
            }
            if self.plan.0.relay_only {
                return Err(OpenError::new(HOP, "the plan is relay only"));
            }
            let plan = EndpointPlan {
                relays: RelayMap::empty(),
                ..self.plan.0.clone()
            };
            let (endpoint, carrier) = bind_hopping(plan, self.key.0.clone()).await?;
            (self.mark)("hop_ask");
            let hop = match list::via(&endpoint, &carrier, &candidates, self.gateway.0.id).await {
                Ok(hop) => hop,
                Err(err) => {
                    endpoint.close().await;
                    return Err(OpenError::new(HOP, err.to_string()));
                }
            };
            (self.mark)("hop_ready");
            let conn = match endpoint.connect(hop.gateway().clone(), alpn).await {
                Ok(conn) => conn,
                Err(err) => {
                    drop(hop);
                    endpoint.close().await;
                    return Err(OpenError::new(HOP, format!("connect: {err}")));
                }
            };
            (self.mark)("hop_connected");
            *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(conn.clone());
            Ok(Box::new(HopSession {
                inner: IrohSession::new(conn),
                _hop: hop,
                endpoint: Some(endpoint),
            }) as Box<dyn Session>)
        })
    }

    fn path(&self) -> PathReport {
        self.last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map_or_else(PathReport::default, path_report)
    }
}

/// A session through a forwarder: the client's own session with the gateway, the forwarder's session it rides, and
/// the endpoint both are on. Dropping it ends all three.
struct HopSession {
    inner: IrohSession,
    _hop: Hop,
    endpoint: Option<Endpoint>,
}

impl Drop for HopSession {
    /// The endpoint's close is handed to the runtime (a drop cannot wait); with none running it is dropped as it is.
    fn drop(&mut self) {
        if let (Some(endpoint), Ok(runtime)) =
            (self.endpoint.take(), tokio::runtime::Handle::try_current())
        {
            runtime.spawn(async move { endpoint.close().await });
        }
    }
}

impl Session for HopSession {
    fn peer(&self) -> PeerId {
        self.inner.peer()
    }
    fn alpn(&self) -> &[u8] {
        self.inner.alpn()
    }
    fn caps(&self) -> Caps {
        self.inner.caps()
    }
    fn open_bi(&self) -> BoxFuture<'_, Result<Pipe, OpenError>> {
        self.inner.open_bi()
    }
    fn accept_bi(&self) -> BoxFuture<'_, Result<Pipe, Ended>> {
        self.inner.accept_bi()
    }
    fn open_uni(&self) -> BoxFuture<'_, Result<Box<dyn SendPipe>, OpenError>> {
        self.inner.open_uni()
    }
    fn accept_uni(&self) -> BoxFuture<'_, Result<Box<dyn RecvPipe>, Ended>> {
        self.inner.accept_uni()
    }
    fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        self.inner.send_datagram(bytes)
    }
    fn recv_datagram(&self) -> BoxFuture<'_, Result<Bytes, Ended>> {
        self.inner.recv_datagram()
    }
    fn path(&self) -> PathReport {
        self.inner.path()
    }
    fn heard(&self) -> Option<u64> {
        self.inner.heard()
    }
    fn close(&self, code: u32, reason: &[u8]) {
        self.inner.close(code, reason);
    }
    fn ended(&self) -> Option<Ended> {
        self.inner.ended()
    }
    /// The client's session ended; then the endpoint is closed and waited on, so the forwarder hears the hop
    /// session's close. The close on drop is handed to a runtime that may stop first, and a close that
    /// never leaves holds the forwarder's flow until the idle timeout (30 s).
    fn closed(&self) -> BoxFuture<'_, Ended> {
        Box::pin(async move {
            let ended = self.inner.closed().await;
            if let Some(endpoint) = &self.endpoint {
                endpoint.close().await;
            }
            ended
        })
    }
    /// The client's own session underneath, so what reads an iroh session's path reads this one's.
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        self.inner.as_any()
    }
}
