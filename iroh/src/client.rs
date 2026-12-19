//! The client side of reach over iroh, as one surface: what a paired client needs and
//! nothing of iroh's own types. `reach_client`'s `iroh` feature re-exports this module, so a client crate names
//! neither this crate nor iroh.
//!
//! - [`Key`], [`Gateway`], [`Invitation`], [`RecordStore`] and [`pair`]: a client's key, the gateway it paired with,
//!   and the pairing exchange.
//! - [`PairedRoute`]: the route to a paired gateway as a [`reach_core::session::Route`]. It owns the dial's
//!   recovery, which was the phone app's own: one endpoint per key for the
//!   process ([`crate::shared`]), the address that answered the last dial named alone, a kept endpoint's or a kept
//!   address's connect that stands still given up, and a redial that is steered, fresh or widened. A caller reads
//!   what happened as closed words through its [`Mark`].
//! - [`HopRoute`]: the route through a forwarder, registered beside the paired route.
//! - [`stand_in`]: the gateway's side for a client's own tests, on loopback.
//!
//! No key, id or address is logged or formatted into an error here.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use iroh::endpoint::Connection;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, SecretKey, TransportAddr};
use reach_core::session::{BoxFuture, Hint, Route, Session};
use reach_core::PeerId;

pub use crate::helper::PairError;
use crate::pairing::Store;
pub use crate::pairing::StoreError;
use crate::session::IrohSession;
use crate::{attest::peer_id, path_report, EndpointPlan, OpenError, PathReport, ROUTE_KIND};
pub use reach_core::pairing::Refusal;

#[path = "client_home.rs"]
mod home;
#[path = "client_hop.rs"]
mod hop;
#[path = "client_memory.rs"]
pub mod memory;
pub use hop::{HopRoute, FORWARDERS_FILE};

/// A client's long-lived secret key. Its `Debug` prints nothing of it.
#[derive(Clone)]
pub struct Key(SecretKey);

impl Key {
    pub fn generate() -> Key {
        Key(SecretKey::generate())
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> Key {
        Key(SecretKey::from_bytes(bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public half: the key a paired row names.
    pub fn peer(&self) -> PeerId {
        peer_id(self.0.public())
    }

    /// This key's Ed25519 signature over `statement` (a wake relay registration's bytes,
    /// `reach_core::wake_bind`). Never logged.
    pub fn sign(&self, statement: &[u8]) -> [u8; 64] {
        self.0.sign(statement).to_bytes()
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// How a client's endpoint is bound for one gateway ([`Gateway::plan`]).
#[derive(Clone)]
pub struct Plan(EndpointPlan);

/// A gateway's dialable address: its key, its relay and its direct addresses. Its `Debug` names the shape only.
#[derive(Clone, PartialEq, Eq)]
pub struct Gateway(EndpointAddr);

impl fmt::Debug for Gateway {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Gateway")
            .field("relay", &self.has_relay())
            .field("direct_addresses", &self.direct_addresses())
            .finish_non_exhaustive()
    }
}

impl Gateway {
    /// The gateway's key.
    pub fn peer(&self) -> PeerId {
        peer_id(self.0.id)
    }

    /// Whether the address carries a relay URL (dialable off the home network).
    pub fn has_relay(&self) -> bool {
        self.0.relay_urls().next().is_some()
    }

    /// How many direct addresses the address carries.
    pub fn direct_addresses(&self) -> usize {
        self.0.ip_addrs().count()
    }

    /// This gateway's key at `addrs` alone, with no relay.
    #[must_use]
    pub fn at(&self, addrs: &[SocketAddr]) -> Gateway {
        Gateway(
            addrs
                .iter()
                .fold(EndpointAddr::new(self.0.id), |gateway, addr| {
                    gateway.with_ip_addr(*addr)
                }),
        )
    }

    /// What a dial names: the whole address, or (`kept`) its relays and the one kept address. `None` when keeping
    /// changes nothing: no address is kept, or the record names that one address and no other.
    fn narrowed(&self, kept: Option<SocketAddr>) -> Option<EndpointAddr> {
        let kept = kept?;
        let mut direct = self.0.ip_addrs();
        if direct.next() == Some(&kept) && direct.next().is_none() {
            return None;
        }
        Some(self.only(kept))
    }

    /// This gateway at the addresses a discovery found, with its relays.
    fn found_at(&self, found: &[SocketAddr]) -> EndpointAddr {
        let relays = self.0.relay_urls().cloned().map(TransportAddr::Relay);
        let found = found.iter().copied().map(TransportAddr::Ip);
        EndpointAddr::from_parts(self.0.id, relays.chain(found))
    }

    /// This gateway with one direct address, `to`, and its relays.
    fn only(&self, to: SocketAddr) -> EndpointAddr {
        let relays = self.0.relay_urls().cloned().map(TransportAddr::Relay);
        EndpointAddr::from_parts(self.0.id, relays.chain([TransportAddr::Ip(to)]))
    }

    /// The client's endpoint plan for this gateway: its relay, and the IP transport for its direct addresses; a
    /// gateway with direct addresses and no relay is dialed directly with no relay at all. With `relay_only`, the
    /// plan has no IP transport, and a gateway that names no relay cannot be reached at all: that is refused here,
    /// before a bind with no transport runs out its dial budget.
    pub fn plan(&self, relay_only: bool) -> Result<Plan, &'static str> {
        let relays = match self.0.relay_urls().next().cloned() {
            Some(relay) => RelayMap::from_iter([relay]),
            None if relay_only => return Err("relay-only, and the pairing names no relay"),
            None if self.0.ip_addrs().next().is_some() => RelayMap::empty(),
            None => return Err("the invitation names no relay and no LAN address"),
        };
        Ok(Plan(EndpointPlan {
            relays,
            ca: CaTlsConfig::default(),
            relay_only,
            alpns: Vec::new(),
        }))
    }
}

/// The invitation text an operator hands a client. Its `Debug` is redacted.
#[derive(Clone)]
pub struct Invitation(crate::pairing::Invitation);

impl fmt::Debug for Invitation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Invitation(..)")
    }
}

impl FromStr for Invitation {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse().map(Invitation)
    }
}

impl Invitation {
    pub fn gateway(&self) -> Gateway {
        Gateway(self.0.gateway.clone())
    }
}

/// A client's record folder: the gateway it paired with and, until the client moves it, its key.
#[derive(Debug, Clone)]
pub struct RecordStore(Store);

impl RecordStore {
    /// Open (creating, 0700) the record folder itself.
    pub fn open_dir(dir: PathBuf) -> Result<Self, StoreError> {
        Store::open_dir(dir).map(RecordStore)
    }

    /// The gateway this client paired with, and the label it was paired under.
    pub fn gateway(&self) -> Result<Option<(String, Gateway)>, StoreError> {
        Ok(self
            .0
            .gateway()?
            .map(|(label, gateway)| (label, Gateway(gateway))))
    }

    pub fn save_gateway(&self, label: &str, gateway: &Gateway) -> Result<(), StoreError> {
        self.0.save_gateway(label, &gateway.0)
    }

    /// The key kept in the folder, made on first use.
    pub fn secret_key(&self) -> Result<Key, StoreError> {
        self.0.secret_key().map(Key)
    }
}

/// Redeem `invitation` with `key` on `vulpine/pair/1`; the label the gateway paired this client under.
pub async fn pair(plan: Plan, key: Key, invitation: &Invitation) -> Result<String, PairError> {
    let endpoint = crate::bind_with_key(plan.0, key.0)
        .await
        .map_err(PairError::Exchange)?;
    let paired = crate::helper::pair_exchange(&endpoint, &invitation.0, None).await;
    endpoint.close().await;
    paired
}

/// Close and forget the process's endpoint for `key`, so its next dial binds a fresh one.
pub fn retire(key: &Key) {
    crate::shared::retire(key.0.public());
}

/// Install the path log for this process onto `out` ([`crate::path_log`]); Err when one is already installed.
pub fn install_path_log(out: Box<dyn std::io::Write + Send>) -> Result<(), String> {
    crate::path_log::install_writer(out)
}

/// The direct address `session`'s selected path reaches the gateway on: where the gateway answered this dial from.
/// None over a relay, and for a session that is not this adapter's.
pub fn answered_from(session: &dyn Session) -> Option<SocketAddr> {
    let conn = connection_of(session)?;
    let paths = conn.paths();
    let path = paths.iter().find(|path| path.is_selected())?;
    match path.remote_addr() {
        TransportAddr::Ip(addr) => Some(*addr),
        _ => None,
    }
}

/// The iroh connection under `session`, when it is this adapter's.
pub(crate) fn connection_of(session: &dyn Session) -> Option<&Connection> {
    session
        .as_any()?
        .downcast_ref::<IrohSession>()
        .map(IrohSession::connection)
}

/// How a [`PairedRoute`] says what it did: closed words only (`endpoint_kept`, `renew`, `endpoint_bound`,
/// `kept_addr`, `dial`, `connected`, `steer`, `redial`, `widen`, and `away`: a saved home address was left out of
/// the dial because the client is not on its network).
pub type Mark = Arc<dyn Fn(&'static str) + Send + Sync>;

/// The most dials one connect makes after its first: a kept endpoint's stall, the kept address's failure, a steer.
pub const REDIALS: usize = 3;
/// How long a kept endpoint's connect may take before a fresh endpoint is tried (over 116 logged
/// dials the median was 8 ms and the p90 352 ms).
pub const KEPT_CONNECT_WAIT: Duration = Duration::from_secs(2);
/// How long a dial that names only the kept address may take before the record's whole list is dialed instead (a
/// home-network handshake took 45 to 189 ms on the device).
pub const KEPT_ADDRESS_WAIT: Duration = Duration::from_millis(1_500);
/// The detail of a connect given up because it stood still.
pub const STALLED: &str = "connect stalled on the kept endpoint";
/// How long a dial of the record's whole list may go without connecting.
pub const SILENT_DIAL_WAIT: Duration = Duration::from_secs(5);
/// The detail of a dial that ended because nothing answered it.
pub const SILENT: &str = "connect heard nothing";
/// The most addresses a route keeps from discovery ([`Route::hint`]).
pub const FOUND_MAX: usize = 8;

struct Dialing {
    /// The endpoint in use, and whether the process already held it.
    endpoint: Option<(Endpoint, bool)>,
    /// The first bind has been marked and the kept address applied.
    started: bool,
    /// The one address this dial names, with the relays; None: the record's whole list.
    named: Option<EndpointAddr>,
    kept: Option<SocketAddr>,
    steer: Option<SocketAddr>,
    /// Addresses a discovery found for this gateway's tag ([`Route::hint`]), not dialed yet.
    found: Vec<SocketAddr>,
    /// The found addresses have been dialed: nothing is left to widen to.
    found_tried: bool,
    redials: usize,
    stall: Duration,
    last: Option<Connection>,
    /// When the dial in flight (or the last one) began, after any stall.
    dial_started: Option<Instant>,
    /// A dial of this route has connected: from then on no connect is cut short (the handshake and the session
    /// start keep the caller's own budget).
    connected_once: bool,
    /// How many of the client's links ride the process's endpoint for this key now, when the client says
    /// ([`PairedRoute::links_alive`]); None: unknown, and a kept endpoint is never renewed.
    live_links: Option<usize>,
}

/// Whether a dial gives the process's kept endpoint up for a fresh one before it starts.
///
/// iroh keeps, per remote, a state actor that remembers every address it was ever given for the gateway and
/// lives on for a minute after the last connection to it closes. A dial on that endpoint in that minute sends its
/// first datagram to every one of those addresses (6 to 11 on the device after one turn; the kept address only
/// narrowed a launch's first dial), and it stands on whatever that state holds: the actor ending its idle minute under
/// the dial drops every Initial (`RemoteStateActor inbox dropped message`), a path selected for a closing link takes
/// every datagram. A fresh endpoint knows only what the dial names: the kept address and the relays.
///
/// - A link alive on the endpoint (`live` > 0) keeps it: the dial goes to that link's working path, and a fresh
///   endpoint of the same key would close the link under it.
/// - An endpoint that no longer remembers the gateway (its actor idled out) holds nothing to stand on: kept.
fn renew(reused: bool, live: usize, remembered: bool) -> bool {
    reused && live == 0 && remembered
}

/// How long a connect may stand before it counts as failed, and the detail it fails with: a kept endpoint's,
/// else one that names a single kept address, else a fresh endpoint dialing the whole list, which ends when
/// nothing has answered ([`SILENT_DIAL_WAIT`]). None once a dial of this route has connected.
fn stall_wait(reused: bool, named: bool, connected_once: bool) -> Option<(Duration, &'static str)> {
    match (connected_once, reused, named) {
        (true, ..) => None,
        (false, true, _) => Some((KEPT_CONNECT_WAIT, STALLED)),
        (false, false, true) => Some((KEPT_ADDRESS_WAIT, STALLED)),
        (false, false, false) => Some((SILENT_DIAL_WAIT, SILENT)),
    }
}

/// The route to the gateway a client paired with.
pub struct PairedRoute {
    plan: Plan,
    key: Key,
    gateway: Gateway,
    mark: Mark,
    /// This host's interface addresses; a test names its own.
    locals: fn() -> Vec<crate::answering::Local>,
    state: Mutex<Dialing>,
}

impl PairedRoute {
    /// `kept` is the address the gateway answered the last dial from, if the client kept one: it is named alone
    /// (with the relays), so the first datagram goes to one address and cannot race the gateway host's other ones.
    pub fn new(
        plan: Plan,
        key: Key,
        gateway: Gateway,
        kept: Option<SocketAddr>,
        mark: Mark,
    ) -> Self {
        PairedRoute {
            plan,
            key,
            gateway,
            mark,
            locals: crate::answering::local_v4,
            state: Mutex::new(Dialing {
                endpoint: None,
                started: false,
                named: None,
                kept,
                steer: None,
                found: Vec::new(),
                found_tried: false,
                redials: 0,
                stall: Duration::ZERO,
                last: None,
                dial_started: None,
                connected_once: false,
                live_links: None,
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, Dialing> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The last dial heard nothing after its handshake and the gateway answers from `to` (the voice hello's
    /// `Deaf`): the next dial names that address alone, on a fresh endpoint.
    pub fn steer(&self, to: SocketAddr) {
        self.state().steer = Some(to);
    }

    /// A self-test's stand-in for a connect that never finishes: the next dial stands still for `stall` first.
    pub fn stall_first(&self, stall: Duration) {
        self.state().stall = stall;
    }

    /// How many of the client's links are alive on this key's endpoint now. With none, a kept endpoint that still
    /// remembers the gateway is given up for a fresh one before the dial ([`renew`]). A client that never says
    /// keeps its endpoint: only it knows whether a link rides it.
    pub fn links_alive(&self, live: usize) {
        self.state().live_links = Some(live);
    }

    /// When the last dial began (its `dial` mark): a caller's dial time runs from here to its protocol's answer.
    pub fn dial_started(&self) -> Option<Instant> {
        self.state().dial_started
    }
}

impl PairedRoute {
    /// The kept address, when this host is on its network (a kept address is a home address).
    fn kept_at_home(&self, kept: Option<SocketAddr>) -> Option<SocketAddr> {
        let locals = (self.locals)();
        kept.filter(|kept| home::dialable(kept, &locals))
    }

    /// The record's whole list without the home addresses this host is not on the network of, marked
    /// `away` when one was left out.
    fn whole_list(&self) -> EndpointAddr {
        let (to, left_out) = home::at_home(&self.gateway.0, &(self.locals)());
        if left_out > 0 {
            (self.mark)("away");
        }
        to
    }

    /// The process's one endpoint for this key, and whether it already held it. One that cannot be bound ends
    /// the connect: no redial would bind one.
    async fn bind(&self) -> Result<(Endpoint, bool), OpenError> {
        let bound = crate::shared::endpoint(self.plan.0.clone(), self.key.0.clone()).await;
        if bound.is_err() {
            self.state().redials = REDIALS;
        }
        bound
    }
}

impl Route for PairedRoute {
    fn kind(&self) -> &'static str {
        ROUTE_KIND
    }

    fn connect<'a>(&'a self, alpn: &'a [u8]) -> BoxFuture<'a, Result<Box<dyn Session>, OpenError>> {
        Box::pin(async move {
            let held = self.state().endpoint.clone();
            let (endpoint, reused) = match held {
                Some(held) => held,
                None => {
                    // One endpoint per key for the whole process: a second endpoint of the same key takes
                    // the id's relay link from the first, and a dial riding the relay on the loser hears nothing.
                    let (mut endpoint, kept) = self.bind().await?;
                    let (first, live) = {
                        let state = self.state();
                        (!state.started, state.live_links)
                    };
                    // After a redial the endpoint is always a fresh one, whatever the process held.
                    let mut reused = kept && first;
                    if first {
                        (self.mark)(if reused {
                            "endpoint_kept"
                        } else {
                            "endpoint_bound"
                        });
                        // A kept endpoint no link rides, which still remembers the gateway, is
                        // given up for a fresh one, so the dial starts from what it names.
                        let remembered =
                            reused && endpoint.remote_info(self.gateway.0.id).await.is_some();
                        if live.is_some_and(|live| renew(reused, live, remembered)) {
                            crate::shared::retire(self.key.0.public());
                            (self.mark)("renew");
                            (endpoint, reused) = self.bind().await?;
                            (self.mark)("endpoint_bound");
                        }
                    }
                    let mut state = self.state();
                    if first {
                        state.started = true;
                        // A kept address is a home address; away from its network it is not named.
                        state.named = self.gateway.narrowed(self.kept_at_home(state.kept));
                        if state.named.is_some() {
                            (self.mark)("kept_addr");
                        }
                    }
                    state.endpoint = Some((endpoint.clone(), reused));
                    (endpoint, reused)
                }
            };
            let (to, wait, stall) = {
                let mut state = self.state();
                let named = state.named.clone();
                let stall = std::mem::take(&mut state.stall);
                // The record's whole list without the home addresses this host is not on the network of.
                let to = named.clone().unwrap_or_else(|| self.whole_list());
                (
                    to,
                    stall_wait(reused, named.is_some(), state.connected_once),
                    stall,
                )
            };
            let dialing = async {
                if !stall.is_zero() {
                    tokio::time::sleep(stall).await;
                }
                (self.mark)("dial");
                self.state().dial_started = Some(Instant::now());
                endpoint.connect(to, alpn).await
            };
            let connected = match wait {
                Some((wait, why)) => tokio::time::timeout(wait, dialing)
                    .await
                    .map_err(|_| OpenError::new(ROUTE_KIND, why))?,
                None => dialing.await,
            };
            let conn = connected.map_err(|err| crate::open_error("connect", err))?;
            (self.mark)("connected");
            tracing::info!(target: "reach::voice", "dial connected {}", crate::conn_note::conn_note(&conn));
            {
                let mut state = self.state();
                state.connected_once = true;
                state.last = Some(conn.clone());
            }
            Ok(Box::new(IrohSession::new(conn)) as Box<dyn Session>)
        })
    }

    fn path(&self) -> PathReport {
        self.state()
            .last
            .as_ref()
            .map_or_else(PathReport::default, path_report)
    }

    /// What the next dial does differently, when there is something: `steer` (the address a deaf dial was answered
    /// from, alone), `redial` (a kept endpoint can go bad under the app: a fresh one, naming what this dial named),
    /// `widen` (the kept address failed on a fresh endpoint: the record's whole list), `found` (everything the
    /// record names has failed: the addresses a discovery found, once).
    fn again(&self) -> bool {
        let mut state = self.state();
        if state.redials >= REDIALS {
            return false;
        }
        let reused = state.endpoint.as_ref().is_some_and(|(_, reused)| *reused);
        let (word, next) = match state.steer.take() {
            Some(to) => ("steer", Some(self.gateway.only(to))),
            None if reused => ("redial", state.named.take()),
            None if state.named.is_some() && !state.found_tried => ("widen", None),
            None if !state.found.is_empty() => {
                let found = std::mem::take(&mut state.found);
                state.found_tried = true;
                ("found", Some(self.gateway.found_at(&found)))
            }
            None => return false,
        };
        crate::shared::retire(self.key.0.public());
        (self.mark)(word);
        state.endpoint = None;
        state.named = next;
        state.redials += 1;
        true
    }

    /// Keep an address a discovery found, to dial once what the record names has failed. Only an
    /// `iroh` hint that parses as a socket address on a local network is kept ([`crate::discover::nearby`]): the
    /// record that named it is unsigned. The dial still names the gateway's key, so a wrong address costs one
    /// redial and reaches nothing.
    fn hint(&self, hint: &Hint) -> bool {
        if hint.route != ROUTE_KIND {
            return false;
        }
        let Ok(addr) = hint.addr.parse::<SocketAddr>() else {
            return false;
        };
        let mut state = self.state();
        if !crate::discover::nearby(&addr)
            || state.found.contains(&addr)
            || state.found.len() >= FOUND_MAX
        {
            return false;
        }
        state.found.push(addr);
        true
    }
}

/// The gateway's side for a client's own tests: loopback only, no relay.
#[path = "client_stand_in.rs"]
pub mod stand_in;

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway(seed: u8) -> EndpointAddr {
        EndpointAddr::new(SecretKey::from_bytes(&[seed; 32]).public())
    }

    /// The text a client stores for a key is the same whichever type wrote it: the phone's owner and push-to-talk
    /// slots were written from iroh's key and are read back through [`PeerId`].
    #[test]
    fn a_keys_text_is_the_same_through_the_contracts_id() {
        let key = Key::from_bytes(&[7; 32]);
        assert_eq!(key.peer().to_string(), key.0.public().to_string());
        assert_eq!(key.peer().as_bytes(), key.0.public().as_bytes());
        assert_eq!(Key::from_bytes(&key.to_bytes()).peer(), key.peer());
        assert_eq!(format!("{key:?}"), "Key(..)");
    }

    #[test]
    fn a_dial_names_the_kept_address_alone_and_keeps_the_relays() {
        let a: SocketAddr = "192.0.2.7:7843".parse().unwrap();
        let b: SocketAddr = "192.0.2.8:7843".parse().unwrap();
        let relay: iroh::RelayUrl = "https://relay.example.".parse().unwrap();
        let record = Gateway(
            gateway(1)
                .with_relay_url(relay.clone())
                .with_ip_addr(a)
                .with_ip_addr(b),
        );
        assert!(
            record.narrowed(None).is_none(),
            "nothing kept: the whole list"
        );
        let named = record.narrowed(Some(b)).expect("two addresses, one kept");
        assert_eq!(named.ip_addrs().collect::<Vec<_>>(), [&b]);
        assert_eq!(named.relay_urls().collect::<Vec<_>>(), [&relay]);
        assert_eq!(named.id, record.0.id);
        // An address the record does not list (learned from the gateway's own frames) is still the one named.
        let learned: SocketAddr = "[2001:db8::7]:7843".parse().unwrap();
        let named = record.narrowed(Some(learned)).unwrap();
        assert_eq!(named.ip_addrs().collect::<Vec<_>>(), [&learned]);
        // A record of that one address is dialed as it is.
        let single = Gateway(gateway(1).with_ip_addr(a));
        assert!(single.narrowed(Some(a)).is_none());
        assert_eq!((record.has_relay(), record.direct_addresses()), (true, 2));
        let moved = record.at(&[b]);
        assert_eq!((moved.has_relay(), moved.direct_addresses()), (false, 1));
        assert_eq!(moved.peer(), record.peer());
        let shown = format!("{record:?}");
        assert!(
            !shown.contains("192.0.2") && !shown.contains("relay.example"),
            "{shown}"
        );
    }

    #[test]
    fn a_plan_is_refused_when_nothing_could_carry_the_dial() {
        let lan = Gateway(gateway(1).with_ip_addr("192.0.2.7:7843".parse().unwrap()));
        assert!(lan.plan(false).is_ok());
        assert_eq!(
            lan.plan(true).err(),
            Some("relay-only, and the pairing names no relay")
        );
        assert_eq!(
            Gateway(gateway(1)).plan(false).err(),
            Some("the invitation names no relay and no LAN address")
        );
    }

    /// What was the phone's `unless_stalled`: only a connect on a kept endpoint or to a
    /// single kept address is cut short, and never once a dial has connected.
    #[test]
    fn only_a_kept_endpoints_or_a_kept_addresss_first_connect_is_cut_short() {
        assert_eq!(
            stall_wait(true, false, false),
            Some((KEPT_CONNECT_WAIT, STALLED))
        );
        assert_eq!(
            stall_wait(true, true, false),
            Some((KEPT_CONNECT_WAIT, STALLED))
        );
        assert_eq!(
            stall_wait(false, true, false),
            Some((KEPT_ADDRESS_WAIT, STALLED))
        );
        assert_eq!(
            stall_wait(false, false, false),
            Some((SILENT_DIAL_WAIT, SILENT)),
            "a fresh endpoint, the whole list: ended when nothing answers (the silent-dial rule)"
        );
        for (reused, named) in [(true, true), (true, false), (false, true), (false, false)] {
            assert_eq!(
                stall_wait(reused, named, true),
                None,
                "a dial that connected keeps its whole budget"
            );
        }
    }

    /// What was the phone's own endpoint renewal.
    #[test]
    fn only_a_kept_endpoint_with_no_link_that_still_remembers_the_gateway_is_renewed() {
        assert!(
            renew(true, 0, true),
            "the barge's dial after the cut link closed"
        );
        assert!(
            !renew(true, 1, true),
            "a link rides it: the dial goes to that link's path"
        );
        assert!(
            !renew(true, 0, false),
            "its actor idled out: nothing kept to stand on"
        );
        assert!(!renew(false, 0, true), "a fresh endpoint is fresh already");
    }

    /// What a redial does differently, without a network: a route that never bound has nothing else to try; a
    /// steer names the address alone; the budget ends it.
    fn route(gateway: Gateway) -> (PairedRoute, Arc<Mutex<Vec<&'static str>>>) {
        route_of(gateway)
    }

    fn route_of(gateway: Gateway) -> (PairedRoute, Arc<Mutex<Vec<&'static str>>>) {
        let marks = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&marks);
        let plan = gateway.plan(false).unwrap();
        let mark: Mark = Arc::new(move |word| seen.lock().unwrap().push(word));
        (
            PairedRoute::new(plan, Key::from_bytes(&[3; 32]), gateway, None, mark),
            marks,
        )
    }

    fn hint(route: &'static str, addr: &str) -> Hint {
        Hint {
            route,
            addr: addr.to_string(),
        }
    }

    /// A private IPv4 fixture as text, written as octets so no network number is spelled out.
    fn lan(ip: [u8; 4], port: u16) -> String {
        SocketAddr::from((ip, port)).to_string()
    }

    #[test]
    fn a_found_address_is_kept_only_when_it_is_an_iroh_address_on_a_local_network() {
        let (route, _marks) = route(Gateway(
            gateway(1).with_ip_addr("192.0.2.7:7843".parse().unwrap()),
        ));
        assert!(route.hint(&hint("iroh", &lan([192, 168, 77, 20], 7843))));
        assert!(
            !route.hint(&hint("iroh", &lan([192, 168, 77, 20], 7843))),
            "the same address twice"
        );
        assert!(
            !route.hint(&hint("tcp", &lan([192, 168, 77, 21], 7843))),
            "another route's hint"
        );
        assert!(
            !route.hint(&hint("iroh", "8.8.8.8:7843")),
            "an address across the internet"
        );
        assert!(!route.hint(&hint("iroh", "gateway.example:7843")), "a name");
        for n in 0..20u8 {
            let _kept = route.hint(&hint("iroh", &lan([10, 20, 30, n], 7843)));
        }
        assert_eq!(route.state().found.len(), FOUND_MAX);
    }

    /// On another network a dial names the relay and none of the record's home addresses,
    /// kept or listed; at home it names them as before.
    #[test]
    fn away_from_home_a_dial_names_no_home_address() {
        use crate::answering::Local;
        fn cafe() -> Vec<Local> {
            vec![Local {
                ip: std::net::Ipv4Addr::new(192, 168, 88, 20),
                mask: "255.255.255.0".parse().unwrap(),
            }]
        }
        fn home() -> Vec<Local> {
            vec![Local {
                ip: std::net::Ipv4Addr::new(10, 20, 30, 37),
                mask: "255.255.255.0".parse().unwrap(),
            }]
        }
        let relay: iroh::RelayUrl = "https://relay.example.".parse().unwrap();
        let kept = SocketAddr::from(([10, 20, 30, 162], 7843));
        let record = || {
            Gateway(
                gateway(1)
                    .with_relay_url(relay.clone())
                    .with_ip_addr(kept)
                    .with_ip_addr(SocketAddr::from(([10, 20, 30, 163], 7843))),
            )
        };
        let (mut route, marks) = route(record());
        route.locals = cafe;
        let named = route.whole_list();
        assert_eq!(named.ip_addrs().count(), 0);
        assert_eq!(named.relay_urls().collect::<Vec<_>>(), [&relay]);
        assert_eq!(route.kept_at_home(Some(kept)), None);
        assert_eq!(*marks.lock().unwrap(), ["away"]);

        let (mut route, marks) = route_of(record());
        route.locals = home;
        assert_eq!(route.whole_list().ip_addrs().count(), 2);
        assert_eq!(route.kept_at_home(Some(kept)), Some(kept));
        assert!(marks.lock().unwrap().is_empty());
    }

    #[test]
    fn found_addresses_are_dialed_once_after_the_record_and_keep_the_relays() {
        let relay: iroh::RelayUrl = "https://relay.example.".parse().unwrap();
        let record = Gateway(
            gateway(1)
                .with_relay_url(relay.clone())
                .with_ip_addr("192.0.2.7:7843".parse().unwrap()),
        );
        let (route, marks) = route(record);
        assert!(!route.again(), "nothing found: nothing else to try");
        assert!(route.hint(&hint("iroh", &lan([192, 168, 77, 20], 7843))));
        assert!(route.again());
        assert_eq!(*marks.lock().unwrap(), ["found"]);
        let named = route
            .state()
            .named
            .clone()
            .expect("the found dial names its addresses");
        assert_eq!(
            named
                .ip_addrs()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [lan([192, 168, 77, 20], 7843)]
        );
        assert_eq!(named.relay_urls().next(), Some(&relay));
        assert!(!route.again(), "found addresses are tried once");
    }

    #[test]
    fn a_redial_is_a_steer_and_is_bounded() {
        let seen: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let marks = Arc::clone(&seen);
        let gateway = Gateway(gateway(1).with_ip_addr("192.0.2.7:7843".parse().unwrap()));
        let route = PairedRoute::new(
            gateway.plan(false).unwrap(),
            Key::from_bytes(&[2; 32]),
            gateway,
            None,
            Arc::new(move |word| marks.lock().unwrap().push(word)),
        );
        assert!(
            !route.again(),
            "a fresh endpoint and the whole list: nothing else to try"
        );
        let to: SocketAddr = "192.0.2.9:7843".parse().unwrap();
        for _ in 0..REDIALS {
            route.steer(to);
            assert!(route.again());
        }
        assert_eq!(
            route
                .state()
                .named
                .as_ref()
                .unwrap()
                .ip_addrs()
                .collect::<Vec<_>>(),
            [&to]
        );
        route.steer(to);
        assert!(!route.again(), "the budget is spent");
        assert_eq!(*seen.lock().unwrap(), ["steer"; REDIALS]);
        assert_eq!(route.kind(), "iroh");
    }
}
