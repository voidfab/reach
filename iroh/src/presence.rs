//! Fleet presence over iroh-gossip. Who is online, and how is the path.
//!
//! - **One topic per home.** The topic is BLAKE3's key derivation over the gateway's EndpointId
//!   ([`topic_for`]), so two homes never share one and nothing but the gateway's public id names it.
//! - **One signed beat per paired machine, every [`BEAT_INTERVAL`].** A [`Beat`] is `{label, role, route, rtt_ms,
//!   sent_at}` in a fixed little-endian layout, signed Ed25519 by the machine's own iroh key over
//!   [`BEAT_DOMAIN`], the topic and the body ([`seal`] / [`open`]). The domain separator keeps it from ever being a
//!   valid TLS, relay-handshake, attestation or delegation signature; the topic keeps a beat from one home out of
//!   another.
//! - **Only paired keys join.** The presence ALPN ([`PRESENCE_ALPN`]) is covered by the helper's accept rule
//!   ([`crate::helper::Gate`]): an unpaired key is closed with `UNPAIRED` before a byte, and a revoke closes a live
//!   presence connection like any other. A client accepts no inbound connection at all ([`Beacon`] binds with no
//!   ALPN), so the topic is a star around the helper, whose membership view is sized for every paired device.
//! - **Only paired beats count.** Gossip forwards bytes from neighbors, so the helper checks every beat itself
//!   ([`Presence::accept`]): the signature, the signer's row (paired, admissible), the label and role against that row,
//!   the clock (within [`SKEW_SECS`]), and that it is newer than the last beat kept for that label. Anything else is
//!   dropped and counted, never stored.
//! - **The newest beat per label** goes to `presence.json` (0600, beside `paired.json`). [`view`] joins it with the
//!   paired list at read time, so a revoked or re-paired device drops out of the view the moment `paired.json`
//!   changes, whether or not the helper is running. A device is online while its last kept beat was received within
//!   [`ONLINE_WITHIN_SECS`] (two beat intervals).
//!
//! Labels only reach a reader: [`PresenceRow`] carries the label, role, online, last seen, route word and RTT. The
//! file keeps the signer's EndpointId (as `paired.json` does) to match a beat to the row it was signed for.
//!
//! Off by default: the helper serves presence only with `[reach] enabled = true` **and** `presence = true`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, Side, VarInt, WeakConnectionHandle,
};
use iroh::{Endpoint, EndpointAddr, EndpointId, PublicKey, SecretKey, Signature};
use iroh_gossip::api::{Event, GossipReceiver, GossipSender};
use iroh_gossip::net::Gossip;
use iroh_gossip::proto::{HyparviewConfig, TopicId};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};

use crate::attest::AttestPolicy;
use crate::pairing::{read_private, Role, Store, StoreError};
use crate::{open_error, path_report, EndpointPlan, OpenError, PathReport};

/// The presence ALPN: iroh-gossip's wire protocol under our own versioned name.
pub use reach_core::alpn::PRESENCE_ALPN;
/// How often a machine beats.
pub const BEAT_INTERVAL: Duration = Duration::from_secs(15);
/// A device is online while its last beat was received within two beat intervals.
pub const ONLINE_WITHIN_SECS: u64 = 2 * BEAT_INTERVAL.as_secs();
/// How far a beat's `sent_at` may sit from the helper's clock (either way) and still count.
pub const SKEW_SECS: u64 = 60;
/// The signed bytes' domain separator.
pub const BEAT_DOMAIN: &[u8] = b"vulpine-beat:1\0";
/// The topic's key-derivation context (BLAKE3 `derive_key`).
pub const TOPIC_CONTEXT: &str = "vulpine-reach presence topic v1";
/// The helper's file of kept beats.
pub const PRESENCE_FILE: &str = "presence.json";
/// The longest label a beat carries (the store's `MAX_LABEL`).
pub const MAX_BEAT_LABEL: usize = crate::pairing::MAX_LABEL;
/// A beat's wire version byte.
const BEAT_VERSION: u8 = 1;
/// The fixed part of a beat: version, signer, sent_at, rtt, role, route, label length.
const BEAT_HEAD: usize = 1 + 32 + 8 + 4 + 1 + 1 + 1;
/// The most bytes one beat takes on the wire.
pub const MAX_BEAT: usize = BEAT_HEAD + MAX_BEAT_LABEL + Signature::LENGTH;
/// `rtt_ms` absent on the wire.
const NO_RTT: u32 = u32::MAX;
/// The helper's membership view: room for every paired device the Admin lists, so the star never sheds a client.
const HELPER_ACTIVE_VIEW: usize = 40;

/// The home's presence topic: derived from the gateway's EndpointId.
pub fn topic_for(gateway: EndpointId) -> TopicId {
    TopicId::from_bytes(blake3::derive_key(TOPIC_CONTEXT, gateway.as_bytes()))
}

/// How a machine reaches the gateway, as a closed word (the route report's `via`, for the iroh route).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Route {
    /// No selected path to the gateway yet.
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
    /// A hole-punched UDP path.
    #[serde(rename = "iroh-direct")]
    IrohDirect,
    /// Through our iroh relay.
    #[serde(rename = "iroh-relay")]
    IrohRelay,
}

impl Route {
    pub const ALL: [Route; 3] = [Route::Unknown, Route::IrohDirect, Route::IrohRelay];

    pub fn word(self) -> &'static str {
        match self {
            Route::Unknown => "unknown",
            Route::IrohDirect => "iroh-direct",
            Route::IrohRelay => "iroh-relay",
        }
    }

    fn code(self) -> u8 {
        match self {
            Route::Unknown => 0,
            Route::IrohDirect => 1,
            Route::IrohRelay => 2,
        }
    }

    fn from_code(code: u8) -> Option<Route> {
        Route::ALL.into_iter().find(|r| r.code() == code)
    }

    /// The route word for a path report (`via` direct or relay; none: unknown).
    pub fn of(report: &PathReport) -> Route {
        match report.via {
            Some("direct") => Route::IrohDirect,
            Some("relay") => Route::IrohRelay,
            _ => Route::Unknown,
        }
    }
}

fn role_code(role: Role) -> u8 {
    match role {
        Role::Client => 0,
        Role::Brain => 1,
        Role::AgentSigner => 2,
    }
}

fn role_from_code(code: u8) -> Option<Role> {
    Role::ALL.into_iter().find(|r| role_code(*r) == code)
}

/// One machine's beat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Beat {
    pub label: String,
    pub role: Role,
    pub route: Route,
    pub rtt_ms: Option<u32>,
    /// Unix seconds on the sender's clock.
    pub sent_at: u64,
}

/// The body: everything but the signature.
fn body(signer: &PublicKey, beat: &Beat) -> Option<Vec<u8>> {
    let label = beat.label.as_bytes();
    if label.is_empty() || label.len() > MAX_BEAT_LABEL {
        return None;
    }
    let mut out = Vec::with_capacity(BEAT_HEAD + label.len());
    out.push(BEAT_VERSION);
    out.extend_from_slice(signer.as_bytes());
    out.extend_from_slice(&beat.sent_at.to_le_bytes());
    out.extend_from_slice(&beat.rtt_ms.unwrap_or(NO_RTT).to_le_bytes());
    out.push(role_code(beat.role));
    out.push(beat.route.code());
    out.push(u8::try_from(label.len()).ok()?);
    out.extend_from_slice(label);
    Some(out)
}

fn signed_bytes(topic: TopicId, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(BEAT_DOMAIN.len() + 32 + body.len());
    out.extend_from_slice(BEAT_DOMAIN);
    out.extend_from_slice(topic.as_bytes());
    out.extend_from_slice(body);
    out
}

/// Encode and sign `beat` with `key` for `topic`. None when the label is empty or too long.
pub fn seal(key: &SecretKey, topic: TopicId, beat: &Beat) -> Option<Vec<u8>> {
    let mut wire = body(&key.public(), beat)?;
    let signature = key.sign(&signed_bytes(topic, &wire));
    wire.extend_from_slice(&signature.to_bytes());
    Some(wire)
}

/// Decode a beat and check its signature for `topic`: the signer and the beat, or None for anything malformed,
/// truncated, padded, of another version, or signed by anyone else or for another topic.
pub fn open(topic: TopicId, wire: &[u8]) -> Option<(EndpointId, Beat)> {
    if wire.len() < BEAT_HEAD + Signature::LENGTH || wire.len() > MAX_BEAT {
        return None;
    }
    let (body, signature) = wire.split_at(wire.len() - Signature::LENGTH);
    let (head, label) = body.split_at(BEAT_HEAD);
    if head[0] != BEAT_VERSION || usize::from(head[BEAT_HEAD - 1]) != label.len() {
        return None;
    }
    let signer = PublicKey::from_bytes(head[1..33].try_into().ok()?).ok()?;
    let signature = Signature::from_bytes(signature.try_into().ok()?);
    signer.verify(&signed_bytes(topic, body), &signature).ok()?;
    let sent_at = u64::from_le_bytes(head[33..41].try_into().ok()?);
    let rtt = u32::from_le_bytes(head[41..45].try_into().ok()?);
    let beat = Beat {
        label: String::from_utf8(label.to_vec()).ok()?,
        role: role_from_code(head[45])?,
        route: Route::from_code(head[46])?,
        rtt_ms: (rtt != NO_RTT).then_some(rtt),
        sent_at,
    };
    crate::pairing::valid_label(&beat.label).then_some((signer, beat))
}

/// Why the helper dropped a beat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    /// Not one well-formed beat with a good signature for this home's topic.
    Malformed,
    /// Signed by a key that is not paired (or revoked), or the paired list could not be read (fail closed).
    Unpaired,
    /// The signer's row needs an attestation it lacks, so its accept rule would refuse it too.
    Custody,
    /// The label or role is not the signer's row's.
    Mismatch,
    /// `sent_at` is more than [`SKEW_SECS`] from the helper's clock.
    Clock,
    /// Not newer than the beat already kept for that label (a replay, or a reordering).
    Old,
}

/// One kept beat, as `presence.json` stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seen {
    pub label: String,
    pub endpoint_id: String,
    pub role: Role,
    pub route: Route,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    /// The sender's clock (unix seconds).
    pub sent_at: u64,
    /// The helper's clock when it kept the beat (unix seconds): what online and last seen are read from.
    pub received_at: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PresenceFile {
    version: u32,
    beats: Vec<Seen>,
}

const PRESENCE_VERSION: u32 = 1;

/// The kept beats on disk; a missing file is none, and an unreadable one reads as none (nobody shows online).
fn read_seen(store: &Store) -> Vec<Seen> {
    match read_private(&store.dir().join(PRESENCE_FILE)) {
        Ok(Some(text)) => serde_json::from_str::<PresenceFile>(&text)
            .ok()
            .filter(|f| f.version == PRESENCE_VERSION)
            .map(|f| f.beats)
            .unwrap_or_default(),
        Ok(None) | Err(_) => Vec::new(),
    }
}

/// The helper's side: checks every beat and keeps the newest per label.
#[derive(Debug, Clone)]
pub struct Presence {
    inner: Arc<PresenceInner>,
}

#[derive(Debug)]
struct PresenceInner {
    store: Store,
    topic: TopicId,
    policy: AttestPolicy,
    seen: Mutex<BTreeMap<String, Seen>>,
    accepted: AtomicU64,
    dropped: AtomicU64,
}

impl Presence {
    /// `policy` is the helper's attestation policy: a row its accept rule would refuse (today's pins
    /// included) never shows online.
    pub fn new(store: Store, topic: TopicId, policy: AttestPolicy) -> Self {
        let seen = read_seen(&store)
            .into_iter()
            .map(|s| (s.label.clone(), s))
            .collect();
        Presence {
            inner: Arc::new(PresenceInner {
                store,
                topic,
                policy,
                seen: Mutex::new(seen),
                accepted: AtomicU64::new(0),
                dropped: AtomicU64::new(0),
            }),
        }
    }

    pub fn topic(&self) -> TopicId {
        self.inner.topic
    }

    /// Beats kept since start.
    pub fn accepted(&self) -> u64 {
        self.inner.accepted.load(Ordering::Relaxed)
    }

    /// Beats dropped since start.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::Relaxed)
    }

    /// Check one beat from the topic and keep it when it is the signer's newest. `now` is unix seconds.
    pub fn accept(&self, wire: &[u8], now: u64) -> Result<(), Dropped> {
        let result = self.check_and_keep(wire, now);
        let counter = match result {
            Ok(()) => &self.inner.accepted,
            Err(_) => &self.inner.dropped,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        result
    }

    fn check_and_keep(&self, wire: &[u8], now: u64) -> Result<(), Dropped> {
        let (signer, beat) = open(self.inner.topic, wire).ok_or(Dropped::Malformed)?;
        let row = match self.inner.store.row_of(signer) {
            Ok(Some(row)) => row,
            Ok(None) | Err(_) => return Err(Dropped::Unpaired),
        };
        if !row.admissible_under(&self.inner.policy) {
            return Err(Dropped::Custody);
        }
        if row.label != beat.label || row.role != beat.role {
            return Err(Dropped::Mismatch);
        }
        if beat.sent_at.abs_diff(now) > SKEW_SECS {
            return Err(Dropped::Clock);
        }
        let signer = signer.to_string();
        let mut seen = self
            .inner
            .seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(kept) = seen.get(&beat.label) {
            if kept.endpoint_id == signer && kept.sent_at >= beat.sent_at {
                return Err(Dropped::Old);
            }
        }
        seen.insert(
            beat.label.clone(),
            Seen {
                label: beat.label,
                endpoint_id: signer,
                role: beat.role,
                route: beat.route,
                rtt_ms: beat.rtt_ms,
                sent_at: beat.sent_at,
                received_at: now,
            },
        );
        // Keep only rows still paired under the same key; the file is best effort (the view re-checks the list).
        if let Ok(paired) = self.inner.store.paired() {
            seen.retain(|label, s| {
                paired
                    .iter()
                    .any(|p| &p.label == label && p.endpoint_id == s.endpoint_id)
            });
        }
        let file = PresenceFile {
            version: PRESENCE_VERSION,
            beats: seen.values().cloned().collect(),
        };
        let _written = self.inner.store.write_json(PRESENCE_FILE, &file);
        Ok(())
    }
}

/// One paired device's presence, as the host's `presence --json` and the Admin card read it: labels only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PresenceRow {
    pub label: String,
    pub role: Role,
    pub online: bool,
    /// When the helper last kept a beat from it (unix seconds); None: no beat since it paired.
    pub seen_at: Option<u64>,
    /// The route word of its last beat; None: no beat.
    pub route: Option<&'static str>,
    pub rtt_ms: Option<u32>,
}

/// Every paired device's presence at `now`: the paired list joined with the kept beats. A beat counts only for the row
/// whose label **and** key it was signed for, so a revoked or re-paired device never shows a stale beat.
pub fn view(store: &Store, now: u64) -> Result<Vec<PresenceRow>, StoreError> {
    let seen = read_seen(store);
    Ok(store
        .paired()?
        .into_iter()
        .map(|row| {
            let kept = seen
                .iter()
                .find(|s| s.label == row.label && s.endpoint_id == row.endpoint_id);
            PresenceRow {
                online: kept.is_some_and(|s| {
                    s.received_at <= now.saturating_add(SKEW_SECS)
                        && now.saturating_sub(s.received_at) <= ONLINE_WITHIN_SECS
                }),
                seen_at: kept.map(|s| s.received_at),
                route: kept.map(|s| s.route.word()),
                rtt_ms: kept.and_then(|s| s.rtt_ms),
                label: row.label,
                role: row.role,
            }
        })
        .collect())
}

/// The gossip actor for one endpoint, on [`PRESENCE_ALPN`]. The helper's view is sized for every paired device.
pub fn gossip(endpoint: &Endpoint, helper: bool) -> Gossip {
    let mut builder = Gossip::builder().alpn(PRESENCE_ALPN).max_message_size(1024);
    if helper {
        builder = builder.membership_config(HyparviewConfig {
            active_view_capacity: HELPER_ACTIVE_VIEW,
            passive_view_capacity: HELPER_ACTIVE_VIEW,
            ..HyparviewConfig::default()
        });
    }
    builder.spawn(endpoint.clone())
}

/// The helper's subscription: every received beat goes through [`Presence::accept`].
pub struct Listener {
    _sender: GossipSender,
    task: tokio::task::JoinHandle<()>,
}

impl Listener {
    /// Join the home's topic (no bootstrap: clients come to the helper) and check every beat.
    pub async fn spawn(gossip: &Gossip, presence: Presence) -> Result<Listener, OpenError> {
        let topic = gossip
            .subscribe(presence.topic(), Vec::new())
            .await
            .map_err(|err| open_error("presence subscribe", err))?;
        let (sender, mut receiver) = topic.split();
        let task = tokio::spawn(async move {
            while let Some(event) = receiver.next().await {
                match event {
                    Ok(Event::Received(message)) => {
                        let _kept = presence.accept(&message.content, crate::pairing::now_secs());
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
        });
        Ok(Listener {
            _sender: sender,
            task,
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A client endpoint's hooks: it accepts no inbound connection, and remembers its connections to the gateway so a beat
/// can report the path (route and RTT) the machine has to it.
#[derive(Clone)]
pub struct GatewayLink {
    gateway: EndpointId,
    conns: Arc<Mutex<Vec<WeakConnectionHandle>>>,
}

impl fmt::Debug for GatewayLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayLink").finish_non_exhaustive()
    }
}

impl GatewayLink {
    pub fn new(gateway: EndpointId) -> Self {
        GatewayLink {
            gateway,
            conns: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// The path of the newest live connection to the gateway; the default (unknown) when there is none.
    pub fn report(&self) -> PathReport {
        let mut conns = self.conns.lock().unwrap_or_else(PoisonError::into_inner);
        conns.retain(|h| h.upgrade().is_some_and(|c| c.close_reason().is_none()));
        conns
            .iter()
            .rev()
            .find_map(WeakConnectionHandle::upgrade)
            .map(|conn| path_report(&conn))
            .unwrap_or_default()
    }
}

impl EndpointHooks for GatewayLink {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if conn.side() == Side::Server {
            // A client serves nothing: the topic is a star around the helper.
            return AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(crate::helper::UNPAIRED),
                reason: b"client".to_vec(),
            };
        }
        if conn.remote_id() == self.gateway {
            let mut conns = self.conns.lock().unwrap_or_else(PoisonError::into_inner);
            conns.retain(|h| h.upgrade().is_some_and(|c| c.close_reason().is_none()));
            conns.push(conn.weak_handle());
        }
        AfterHandshakeOutcome::Accept
    }
}

/// Bind a client endpoint for presence: `key`, no ALPN served, and the [`GatewayLink`] hooks.
pub async fn bind_client(
    mut plan: EndpointPlan,
    key: SecretKey,
    gateway: EndpointId,
) -> Result<(Endpoint, GatewayLink), OpenError> {
    plan.alpns = Vec::new();
    let link = GatewayLink::new(gateway);
    let builder = crate::builder(plan).secret_key(key).hooks(link.clone());
    let endpoint = crate::bind_gate::bind(builder)
        .await
        .map_err(|err| open_error("bind", err))?;
    Ok((endpoint, link))
}

/// What one machine beats as.
#[derive(Debug, Clone)]
pub struct BeaconPlan {
    /// The gateway this machine paired with (its id and relay, from `gateway.json`).
    pub gateway: EndpointAddr,
    /// The label the gateway paired it under.
    pub label: String,
    pub role: Role,
    pub interval: Duration,
}

/// A machine's beacon: joins the home's topic through the gateway and beats every interval.
pub struct Beacon {
    gossip: Gossip,
    task: tokio::task::JoinHandle<()>,
    sent: Arc<AtomicU64>,
}

impl Beacon {
    /// Start beating from `endpoint` (bound with this machine's key, ideally by [`bind_client`] so `link` reports the
    /// path). The first beat goes out at once.
    pub fn spawn(
        endpoint: &Endpoint,
        link: GatewayLink,
        plan: BeaconPlan,
    ) -> Result<Beacon, OpenError> {
        // Dial the gateway by key through its relay, as every other reach dial (no address-lookup service).
        let lookup = MemoryLookup::from_endpoint_info([plan.gateway.clone()]);
        endpoint
            .address_lookup()
            .map_err(|err| open_error("presence lookup", err))?
            .add(lookup);
        let gossip = gossip(endpoint, false);
        let key = endpoint.secret_key().clone();
        let topic = topic_for(plan.gateway.id);
        let sent = Arc::new(AtomicU64::new(0));
        let counter = Arc::clone(&sent);
        let api = gossip.clone();
        let task = tokio::spawn(async move {
            let Ok(subscribed) = api.subscribe(topic, vec![plan.gateway.id]).await else {
                return;
            };
            let (sender, receiver) = subscribed.split();
            beat_loop(&key, topic, &plan, &link, &sender, receiver, &counter).await;
        });
        Ok(Beacon { gossip, task, sent })
    }

    /// Beats handed to gossip since start.
    pub fn sent(&self) -> u64 {
        self.sent.load(Ordering::Relaxed)
    }

    pub async fn shutdown(self) {
        self.task.abort();
        let _left = self.gossip.shutdown().await;
    }
}

async fn beat_loop(
    key: &SecretKey,
    topic: TopicId,
    plan: &BeaconPlan,
    link: &GatewayLink,
    sender: &GossipSender,
    mut receiver: GossipReceiver,
    sent: &AtomicU64,
) {
    let mut tick = tokio::time::interval(plan.interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _tick = tick.tick() => {
                let report = link.report();
                let beat = Beat {
                    label: plan.label.clone(),
                    role: plan.role,
                    route: Route::of(&report),
                    rtt_ms: report.rtt_ms.map(|ms| u32::try_from(ms).unwrap_or(NO_RTT - 1)),
                    sent_at: crate::pairing::now_secs(),
                };
                let Some(wire) = seal(key, topic, &beat) else { return };
                if sender.broadcast(Bytes::from(wire)).await.is_err() {
                    return;
                }
                sent.fetch_add(1, Ordering::Relaxed);
            }
            // Drain the topic so the subscription never lags; a client keeps no one else's beats.
            event = receiver.next() => {
                if event.is_none() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "presence_tests.rs"]
mod tests;
