//! The helper's doors (feature `door`): listeners beside the iroh endpoint for a
//! client that cannot open the carrier's own QUIC, which today means a browser. Two kinds, either or both:
//! WebTransport (`webtransport`) and WebRTC data channels (`webrtc`), each on a UDP
//! port of its own. What follows holds for both.
//!
//! - **One authority.** The door asks the helper's own [`Gate`]: the same paired list, the same accept rule
//!   (`reach_core::accept`) and the same custody policy as a connection on the iroh carrier. It holds no list.
//! - **What it serves.** `vulpine/pair/1` always, answered by the same code as the iroh carrier's pairing, and
//!   `vulpine/voice/1` when the helper serves voice, through the same bridge. Everything else is refused.
//!   A delegation is never honoured through a door.
//! - **Revocation.** The gate tells the door whenever the paired list changed ([`Gate::on_change`]), and the door
//!   closes every session the list no longer admits.
//! - **The certificate** lives 13 days and is replaced every [`ROTATE`]. The door keeps the one it serves and the
//!   one it will serve next, and the helper's key signs their hashes ([`reach_core::door::Pins`]). A paired
//!   client holds that key already, so it trusts a pins list from anywhere. Both are kept in the reach folder
//!   (`door-certs.json`, owner-only), so a helper that restarts serves the certificates its paired browsers
//!   already pinned. **Both doors serve the same certificate**, so one pins list covers them.
//!
//! Off unless `[reach] doors` lists `webtransport` or `webrtc`.

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use iroh::{EndpointId, SecretKey};
use reach_core::accept::Admission;
use reach_core::door::{kind, Pin, Pins, PinsFile};
use reach_core::session::{Listener, RecvPipe, Session};
use reach_core::PeerId;
use reach_webrtc::{Cert as RtcCert, Door as RtcDoor, DoorOptions as RtcOptions};
use reach_webtransport::{Admit, CertError, CertParts, Door, DoorCert, DoorOptions};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::attest::{peer_id, MAX_ATTESTATION};
use crate::helper::{pair_reply, Gate, Helper, PairError, PAIRED_DONE, PAIR_ALPN, PAIR_TIMEOUT};
use crate::pairing::{now_secs, read_private, Refusal, Store, Token};
use crate::session::endpoint_id;
use crate::OpenError;

pub use crate::helper::{DoorControl, PinsSource};
pub use reach_webrtc::DoorRoute as RtcDoorRoute;
pub use reach_webtransport::{DoorRoute, Sign, PATH, ROUTE};

/// How often the door's certificate is replaced: half its life, so a client that pinned the current and the next
/// one rides through a rotation.
pub const ROTATE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// How often the rotation checks the clock. A wall-clock check, so a host that slept still rotates on waking.
const CHECK: Duration = Duration::from_secs(10 * 60);
/// How long a client has to answer the hello at the helper's doors. A passkey's assertion is made
/// for the door's nonce, so a person confirms it inside the hello, and the 5 seconds a key needs are not enough.
/// The door cannot tell which proof is coming, so every hello gets this long; at most 64 may wait at once.
pub const HELLO_WAIT: Duration = Duration::from_secs(60);

/// A certificate with less than this left is not worth moving to.
const WORTH: u64 = 24 * 60 * 60;
/// The name in the door's certificate. A client trusts the certificate by its hash, never by this name, and no
/// address or host name of the gateway is ever put in it.
const NAMES: [&str; 1] = ["localhost"];

/// The accept rule for a door, read from the helper's gate.
struct GateAdmit(Gate);

impl Admit for GateAdmit {
    fn admit(&self, peer: &PeerId, alpn: &[u8], _service: &str) -> Admission {
        let began = Instant::now();
        let admission = if alpn == PAIR_ALPN {
            // Open to any key, as on the carrier: the pairing handler takes only a live invitation.
            Admission::Admit
        } else {
            // A store that cannot be read: closed (fail closed). The row is read by the contract's id, so a
            // passkey row, whose id is a hash and no carrier key, is found here and nowhere else.
            match self.0.store().row_of_peer(peer) {
                Ok(row) => {
                    reach_core::accept::admit_under(row.as_ref(), alpn, self.0.policy(), || false)
                }
                Err(_) => Admission::Unpaired,
            }
        };
        crate::helper_log::gate(alpn, admission, began);
        admission
    }

    /// What the row's passkey asks of an assertion. None for a row that is proved by a signature.
    fn passkey(&self, peer: &PeerId) -> Option<reach_core::passkey::Rule> {
        let row = self.0.store().row_of_peer(peer).ok()??;
        row.passkey?.rule()
    }
}

/// The file the door's certificates are kept in, in the reach folder. It holds their private keys: 0600, as every
/// file there. The keys end TLS for the door and nothing else; the helper's own key is never in it.
pub const CERTS_FILE: &str = "door-certs.json";
const CERTS_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptCert {
    der: String,
    key: String,
    not_before: u64,
    not_after: u64,
}

impl Drop for KeptCert {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.key).into_bytes();
        bytes.fill(0);
    }
}

impl KeptCert {
    fn of(cert: &DoorCert) -> Self {
        let parts = cert.to_parts();
        KeptCert {
            der: reach_core::hex::hex(&parts.der),
            key: reach_core::hex::hex(&parts.key),
            not_before: parts.not_before,
            not_after: parts.not_after,
        }
    }

    fn cert(&self) -> Option<DoorCert> {
        DoorCert::from_parts(CertParts {
            der: reach_core::hex::unhex(&self.der)?,
            key: reach_core::hex::unhex(&self.key)?,
            not_before: self.not_before,
            not_after: self.not_after,
        })
        .ok()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeptCerts {
    version: u32,
    rotate_at: u64,
    current: KeptCert,
    next: KeptCert,
}

/// The certificate the door serves and the one it serves next.
struct Certs {
    current: DoorCert,
    next: DoorCert,
    /// When `next` takes over, unix seconds.
    rotate_at: u64,
}

impl Certs {
    fn fresh(now: u64) -> Result<Self, CertError> {
        let rotate_at = now.checked_add(ROTATE.as_secs()).ok_or(CertError::Time)?;
        Ok(Certs {
            current: DoorCert::generate(&NAMES, now)?,
            next: DoorCert::generate(&NAMES, rotate_at)?,
            rotate_at,
        })
    }

    /// The certificates kept from the last run when they are still worth serving, else two new ones. What is
    /// served is written back, so the next start finds it. A file that cannot be read or written is said once and
    /// the door serves from memory: paired browsers then need a new link after the next restart.
    fn open(store: &Store, now: u64) -> Result<Self, CertError> {
        let kept = read_private(&store.dir().join(CERTS_FILE))
            .ok()
            .flatten()
            .and_then(|text| serde_json::from_str::<KeptCerts>(&text).ok())
            .filter(|kept| kept.version == CERTS_VERSION)
            .and_then(|kept| {
                Some(Certs {
                    current: kept.current.cert()?,
                    next: kept.next.cert()?,
                    rotate_at: kept.rotate_at,
                })
            })
            .filter(|certs| certs.current.not_after() > now.saturating_add(WORTH));
        let certs = match kept {
            Some(certs) => certs,
            None => Certs::fresh(now)?,
        };
        certs.keep(store);
        Ok(certs)
    }

    fn keep(&self, store: &Store) {
        let kept = KeptCerts {
            version: CERTS_VERSION,
            rotate_at: self.rotate_at,
            current: KeptCert::of(&self.current),
            next: KeptCert::of(&self.next),
        };
        if store.write_json(CERTS_FILE, &kept).is_err() {
            eprintln!("vulpine-reach: door: certificates not kept; a restart makes new ones");
        }
    }

    fn due(&self, now: u64) -> bool {
        now >= self.rotate_at
    }

    /// Move to the next certificate and make the one after it. When the clock jumped past the next one's life too
    /// (a host asleep for weeks), start over with two new ones.
    fn advance(&mut self, now: u64) -> Result<(), CertError> {
        let usable =
            self.next.not_before() <= now && self.next.not_after() > now.saturating_add(WORTH);
        if !usable {
            *self = Certs::fresh(now)?;
            return Ok(());
        }
        let rotate_at = now.checked_add(ROTATE.as_secs()).ok_or(CertError::Time)?;
        let after = DoorCert::generate(&NAMES, rotate_at)?;
        self.current = std::mem::replace(&mut self.next, after);
        self.rotate_at = rotate_at;
        Ok(())
    }

    fn pins(&self, gateway: PeerId, port: u16) -> Pins {
        let pin = |cert: &DoorCert| Pin {
            sha256: cert.fingerprint(),
            not_after: cert.not_after(),
        };
        Pins {
            gateway,
            port,
            pins: vec![pin(&self.current), pin(&self.next)],
        }
    }
}

/// The pins list signed by the helper's key, as one line of JSON.
fn signed(certs: &Certs, key: &SecretKey, port: u16) -> String {
    let pins = certs.pins(peer_id(key.public()), port);
    let signature = pins
        .statement()
        .map(|statement| key.sign(&statement).to_bytes().to_vec())
        .unwrap_or_default();
    serde_json::to_string(&PinsFile::new(&pins, &signature)).unwrap_or_default()
}

/// Read a stream to its end, at most `max` bytes; None when it is longer or it fails.
async fn read_to_end(recv: &mut dyn RecvPipe, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    while let Some(n) = recv.read(&mut buf).await.ok()? {
        out.extend_from_slice(&buf[..n]);
        if out.len() > max {
            return None;
        }
    }
    Some(out)
}

/// What the door's serving task needs of the helper.
struct Serving {
    gate: Gate,
    gateway: EndpointId,
    /// Sessions that came in through a relay.
    relayed: Arc<std::sync::atomic::AtomicU64>,
    /// The relay door's hub, which a relayed session is vouched for at.
    hub: Option<crate::door_relay::Hub>,
    #[cfg(feature = "voice")]
    voice: Option<crate::voice::bridge::VoiceHandler>,
}

impl Serving {
    /// `vulpine/pair/1` on a door session: the token (and an optional attestation) in, one line out, exactly as
    /// [`crate::helper::PairHandler`] answers it on the carrier.
    async fn pair(self: Arc<Self>, session: Arc<dyn Session>) {
        let exchange = async {
            let client = endpoint_id(&session.peer())?;
            let mut pipe = session.accept_bi().await.ok()?;
            // After the token: an attestation, or a passkey.
            let most = 32 + MAX_ATTESTATION.max(reach_core::passkey::PAIR_BLOCK_MAX);
            let bytes = read_to_end(pipe.recv.as_mut(), most).await?;
            let reply = pair_reply(
                self.gate.store(),
                self.gate.policy(),
                client,
                self.gateway,
                &bytes,
                true,
            )?;
            pipe.send.write_all(reply.as_bytes()).await.ok()?;
            pipe.send.finish().ok()?;
            // Wait for the client to read the line and close (or for the timeout).
            let _closed = session.closed().await;
            Some(())
        };
        let _done = tokio::time::timeout(PAIR_TIMEOUT, exchange).await;
        session.close(PAIRED_DONE, b"");
    }

    async fn run(self: Arc<Self>, door: Arc<dyn Listener>) {
        while let Ok(incoming) = door.accept().await {
            let alpn = incoming.alpn().to_vec();
            let Ok(session) = incoming.admit().await else {
                continue;
            };
            let session: Arc<dyn Session> = Arc::from(session);
            if session.path().via == Some(reach_core::path::via::DOOR_RELAY) {
                self.relayed
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            if alpn == PAIR_ALPN {
                tokio::spawn(Arc::clone(&self).pair(session));
                continue;
            }
            // Its key is paired: the relay that carries it is told, for as long as the session is served. A pairing is
            // open to any key and is not vouched for.
            let vouched = match relayed_from(session.as_ref()) {
                None => None,
                Some(from) => {
                    let vouched = self.hub.as_ref().and_then(|hub| {
                        let vouched = hub.vouch(&from)?;
                        Some((hub.clone(), from, vouched))
                    });
                    if vouched.is_none() {
                        // The flow ended while the hello was still being answered.
                        session.close(crate::REFUSED, b"relay gone");
                        continue;
                    }
                    vouched
                }
            };
            // last_seen is best effort, as on the carrier: a failed write never refuses a paired key. It is a
            // locked, synced file write, so it runs beside the session and never in front of its first frame.
            {
                let (store, peer) = (self.gate.store().clone(), session.peer());
                tokio::task::spawn_blocking(move || {
                    let _touched = store.touch_peer(&peer, now_secs());
                });
            }
            #[cfg(feature = "voice")]
            if alpn == crate::voice::VOICE_ALPN {
                if let Some(voice) = self.voice.clone() {
                    tokio::spawn(async move {
                        let following = Arc::clone(&session);
                        tokio::select! {
                            _ = voice.serve(session) => {}
                            () = keep_vouched(following.as_ref(), vouched) => {}
                        }
                    });
                    continue;
                }
            }
            session.close(crate::REFUSED, b"not served");
            drop(vouched);
        }
    }
}

/// How often a relayed session is asked which flow it is on.
#[cfg(feature = "voice")]
const FOLLOW: Duration = Duration::from_secs(1);

/// Keep the relay told which flow carries `session`, until dropped: a browser whose address changed goes on under a
/// new flow, and that is the one to keep. The old flow stands for nothing then.
#[cfg(feature = "voice")]
async fn keep_vouched(
    session: &dyn Session,
    vouched: Option<(
        crate::door_relay::Hub,
        SocketAddr,
        crate::door_relay::Vouched,
    )>,
) {
    let Some((hub, mut at, mut vouched)) = vouched else {
        return std::future::pending().await;
    };
    loop {
        tokio::time::sleep(FOLLOW).await;
        let Some(now) = relayed_from(session).filter(|now| *now != at) else {
            continue;
        };
        if let Some(new) = hub.vouch(&now) {
            at = now;
            drop(std::mem::replace(&mut vouched, new));
        }
    }
}

/// The relayed flow's address a door session arrives from, whichever door it is of.
fn relayed_from(session: &dyn Session) -> Option<SocketAddr> {
    reach_webtransport::relayed_from(session).or_else(|| reach_webrtc::relayed_from(session))
}

/// The WebRTC door's form of a certificate: the same bytes and the same key.
fn rtc_cert(cert: &DoorCert) -> RtcCert {
    let parts = cert.to_parts();
    RtcCert::new(parts.der, parts.key)
}

/// The doors the helper serves, held weakly by what outlives the call that made them.
#[derive(Clone)]
struct Served {
    web: Option<Weak<Door>>,
    rtc: Option<Weak<RtcDoor>>,
}

impl Served {
    /// Serve `cert` at every door from now on. None when a door is gone: the helper is stopping.
    fn rotate(&self, cert: &DoorCert) -> Option<Result<(), OpenError>> {
        let web = match &self.web {
            Some(door) => Some(door.upgrade()?),
            None => None,
        };
        let rtc = match &self.rtc {
            Some(door) => Some(door.upgrade()?),
            None => None,
        };
        let moved = web
            .map_or(Ok(()), |door| door.rotate(cert))
            .and_then(|()| rtc.map_or(Ok(()), |door| door.rotate(&rtc_cert(cert))));
        Some(moved)
    }

    /// Close every session the gate no longer admits, and every session whose relayed flow is gone, at every
    /// door. Returns how many were closed.
    fn recheck(&self) -> usize {
        let web = self.web.as_ref().and_then(Weak::upgrade);
        let rtc = self.rtc.as_ref().and_then(Weak::upgrade);
        web.map_or(0, |door| door.recheck()) + rtc.map_or(0, |door| door.recheck())
    }

    /// Close the session the relayed flow at `from` carried, at whichever door. Returns how many were closed.
    fn flow_ended(&self, from: &SocketAddr) -> usize {
        let web = self.web.as_ref().and_then(Weak::upgrade);
        let rtc = self.rtc.as_ref().and_then(Weak::upgrade);
        web.map_or(0, |door| door.flow_ended(from)) + rtc.map_or(0, |door| door.flow_ended(from))
    }
}

/// Replace the doors' certificate when it is due, and sign the new pins list.
async fn rotate(
    served: Served,
    mut certs: Certs,
    pins: Arc<Mutex<String>>,
    key: SecretKey,
    port: u16,
    store: Store,
) {
    loop {
        tokio::time::sleep(CHECK).await;
        let now = now_secs();
        if !certs.due(now) {
            continue;
        }
        let moved = match certs.advance(now) {
            Ok(()) => match served.rotate(&certs.current) {
                Some(moved) => moved.map_err(|err| err.to_string()),
                None => return,
            },
            Err(err) => Err(err.to_string()),
        };
        match moved {
            Ok(()) => {
                certs.keep(&store);
                *pins.lock().unwrap_or_else(PoisonError::into_inner) = signed(&certs, &key, port);
                eprintln!("vulpine-reach: door: certificate rotated");
            }
            // Said, and tried again at the next check: the door keeps serving what it has.
            Err(err) => eprintln!("vulpine-reach: door: certificate not rotated: {err}"),
        }
    }
}

/// Where the helper's doors listen. None: that door is not served.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Listen {
    pub webtransport: Option<SocketAddr>,
    pub webrtc: Option<SocketAddr>,
}

impl Listen {
    /// The doors `doors` lists (`[reach] doors`), each on its own UDP port on every interface.
    pub fn every_interface(doors: &[&str], port: u16, rtc_port: u16) -> Self {
        let on = |word: &str, port: u16| {
            doors
                .contains(&word)
                .then(|| SocketAddr::from((Ipv6Addr::UNSPECIFIED, port)))
        };
        Listen {
            webtransport: on(kind::WEBTRANSPORT, port),
            webrtc: on(kind::WEBRTC, rtc_port),
        }
    }
}

/// The helper's running doors.
pub struct Doors {
    web: Option<Arc<Door>>,
    rtc: Option<Arc<RtcDoor>>,
    /// The relay door's hub, told where these doors listen.
    hub: Option<crate::door_relay::Hub>,
    relayed: Arc<std::sync::atomic::AtomicU64>,
    stranded: Arc<std::sync::atomic::AtomicU64>,
    port: u16,
    pins: Arc<Mutex<String>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Doors {
    /// The WebTransport door alone, on one address (port 0: the system picks).
    pub fn start_on(helper: &Helper, addr: SocketAddr) -> Result<Self, OpenError> {
        let listen = Listen {
            webtransport: Some(addr),
            webrtc: None,
        };
        Self::start(helper, None, &listen)
    }

    /// Serve the doors `listen` names behind `helper`'s gate. Called inside the helper's runtime. A door that
    /// cannot bind fails the call, and then none is served. `hub`: the relay door's, when the helper serves
    /// `vulpine/door/1` ([`crate::door_relay::serve`]).
    pub fn start(
        helper: &Helper,
        hub: Option<&crate::door_relay::Hub>,
        listen: &Listen,
    ) -> Result<Self, OpenError> {
        let gate = helper.gate().clone();
        let key = helper.endpoint().secret_key().clone();
        let store = gate.store().clone();
        let certs = Certs::open(&store, now_secs())
            .map_err(|err| OpenError::new(ROUTE, err.to_string()))?;
        // `mut` only when the voice build can push the voice ALPN; without it the vec is never changed.
        #[cfg_attr(not(feature = "voice"), allow(unused_mut))]
        let mut alpns: Vec<&'static [u8]> = vec![PAIR_ALPN];
        #[cfg(feature = "voice")]
        if helper.voice_handler().is_some() {
            alpns.push(crate::voice::VOICE_ALPN);
        }
        let admit: Arc<dyn Admit> = Arc::new(GateAdmit(gate.clone()));
        // With the relay door served, each door learns which of its sessions came through a relay.
        let hub = hub.cloned();
        let through_relay = hub
            .as_ref()
            .map(crate::door_relay::Hub::relayed)
            .unwrap_or_default();
        let web = match listen.webtransport {
            Some(addr) => Some(Arc::new(Door::bind(
                addr,
                &certs.current,
                Arc::clone(&admit),
                DoorOptions {
                    hello_timeout: HELLO_WAIT,
                    relayed: through_relay.clone(),
                    ..DoorOptions::serving(&alpns)
                },
            )?)),
            None => None,
        };
        let rtc = match listen.webrtc {
            Some(addr) => Some(Arc::new(RtcDoor::bind(
                addr,
                &rtc_cert(&certs.current),
                Arc::clone(&admit),
                RtcOptions {
                    hello_timeout: HELLO_WAIT,
                    relayed: through_relay.clone(),
                    ..RtcOptions::serving(&alpns)
                },
            )?)),
            None => None,
        };
        // The port the signed pins name: the WebTransport door's, or the WebRTC door's when it is the only one.
        let port = web
            .as_ref()
            .and_then(|door| door.local_addr())
            .map(|bound| bound.port())
            .or_else(|| rtc.as_ref().map(|door| door.local_addr().port()))
            .ok_or_else(|| OpenError::new(ROUTE, "no door is listed"))?;
        // A relayed flow reaches each door on this machine's own loopback address.
        if let Some(hub) = &hub {
            use crate::door_relay::Kind;
            let here = |port: u16| SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
            if let Some(bound) = web.as_ref().and_then(|door| door.local_addr()) {
                hub.set_door(Kind::WebTransport, here(bound.port()));
            }
            if let Some(door) = &rtc {
                hub.set_door(Kind::WebRtc, here(door.local_addr().port()));
            }
        }
        let relayed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let pins = Arc::new(Mutex::new(signed(&certs, &key, port)));
        let served = Served {
            web: web.as_ref().map(Arc::downgrade),
            rtc: rtc.as_ref().map(Arc::downgrade),
        };
        let watching = served.clone();
        gate.on_change(Arc::new(move || {
            watching.recheck();
        }));
        // A relayed flow ended (its relay left, or was revoked): the session it carried is closed.
        let stranded = Arc::new(std::sync::atomic::AtomicU64::new(0));
        if let Some(hub) = &hub {
            let (watching, count) = (served.clone(), Arc::clone(&stranded));
            hub.on_end(Arc::new(move |from| {
                let closed = u64::try_from(watching.flow_ended(from)).unwrap_or(u64::MAX);
                count.fetch_add(closed, std::sync::atomic::Ordering::Relaxed);
            }));
        }
        let serving = Arc::new(Serving {
            gate,
            gateway: key.public(),
            relayed: Arc::clone(&relayed),
            hub: hub.clone(),
            #[cfg(feature = "voice")]
            voice: helper.voice_handler().cloned(),
        });
        let mut tasks = vec![tokio::spawn(rotate(
            served,
            certs,
            Arc::clone(&pins),
            key,
            port,
            store,
        ))];
        if let Some(door) = &web {
            let door: Arc<dyn Listener> = Arc::clone(door) as Arc<dyn Listener>;
            tasks.push(tokio::spawn(Arc::clone(&serving).run(door)));
        }
        if let Some(door) = &rtc {
            let door: Arc<dyn Listener> = Arc::clone(door) as Arc<dyn Listener>;
            tasks.push(tokio::spawn(Arc::clone(&serving).run(door)));
        }
        Ok(Doors {
            web,
            rtc,
            hub,
            relayed,
            stranded,
            port,
            pins,
            tasks,
        })
    }

    /// The UDP port the signed pins name: the WebTransport door's, or the WebRTC door's when it is the only one.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The WebRTC door's UDP port, when that door is served.
    pub fn rtc_port(&self) -> Option<u16> {
        self.rtc.as_ref().map(|door| door.local_addr().port())
    }

    /// How many sessions the doors have admitted so far.
    pub fn admitted(&self) -> u64 {
        self.web.as_ref().map_or(0, |door| door.admitted())
            + self.rtc.as_ref().map_or(0, |door| door.admitted())
    }

    /// How many of those came in through a relay (their path reads `door-relay`).
    pub fn admitted_by_relay(&self) -> u64 {
        self.relayed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many sessions were closed because the relayed flow that carried them ended.
    pub fn closed_with_their_relay(&self) -> u64 {
        self.stranded.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The signed pins list, one line of JSON ([`reach_core::door::PinsFile`]). Public.
    pub fn pins_json(&self) -> String {
        self.pins
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The pins list for the control socket's `door-pins` (`Helper::serve_control_with`).
    pub fn pins_source(&self) -> PinsSource {
        let pins = Arc::clone(&self.pins);
        Arc::new(move || pins.lock().unwrap_or_else(PoisonError::into_inner).clone())
    }

    /// What the control socket answers about these doors (`Helper::serve_control_with`).
    pub fn control(&self) -> DoorControl {
        DoorControl {
            pins: self.pins_source(),
            rtc_port: self.rtc_port(),
        }
    }

    /// Stop listening and close every session.
    pub fn shutdown(self) {
        for task in &self.tasks {
            task.abort();
        }
        if let Some(hub) = &self.hub {
            hub.clear_doors();
        }
        if let Some(door) = &self.web {
            door.shutdown();
        }
        if let Some(door) = &self.rtc {
            door.shutdown();
        }
    }
}

/// The client's side of pairing through a door: on a session opened for `vulpine/pair/1`, send the invitation's
/// token and read the gateway's answer. Returns the label the gateway paired this key under.
pub async fn pair_over(session: &dyn Session, token: &Token) -> Result<String, PairError> {
    pair_message(session, &token.0).await
}

/// [`pair_over`] for a passkey. The session was opened for `vulpine/pair/1` by any key that signs
/// its hello; the row that is made is named by the passkey in `block`, and that key is not paired.
pub async fn pair_passkey_over(
    session: &dyn Session,
    token: &Token,
    block: &reach_core::passkey::PairBlock,
) -> Result<String, PairError> {
    let mut message = token.0.to_vec();
    let block = block
        .encode()
        .ok_or_else(|| PairError::Exchange(OpenError::new(ROUTE, "passkey".to_string())))?;
    message.extend_from_slice(&block);
    pair_message(session, &message).await
}

async fn pair_message(session: &dyn Session, message: &[u8]) -> Result<String, PairError> {
    let failed = |what: &str| PairError::Exchange(OpenError::new(ROUTE, what.to_string()));
    let exchange = async {
        let mut pipe = session.open_bi().await.map_err(PairError::Exchange)?;
        pipe.send
            .write_all(message)
            .await
            .map_err(|_| failed("send"))?;
        pipe.send.finish().map_err(|_| failed("send"))?;
        read_to_end(pipe.recv.as_mut(), 256)
            .await
            .ok_or_else(|| failed("answer"))
    };
    let reply = tokio::time::timeout(PAIR_TIMEOUT, exchange)
        .await
        .map_err(|_| failed("timed out"))??;
    session.close(PAIRED_DONE, b"");
    let reply = String::from_utf8_lossy(&reply).trim().to_string();
    if let Some(label) = reply.strip_prefix("ok ") {
        if !crate::pairing::valid_label(label) {
            return Err(failed("unreadable"));
        }
        return Ok(label.to_string());
    }
    reply
        .strip_prefix("no ")
        .and_then(Refusal::from_word)
        .map(PairError::Refused)
        .map_or_else(|| Err(failed("unreadable")), Err)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_763_337_600;
    const DAY: u64 = 24 * 60 * 60;

    #[test]
    fn the_next_certificate_starts_before_the_current_one_ends() {
        let certs = Certs::fresh(NOW).unwrap();
        assert!(!certs.due(NOW + 7 * DAY - 1));
        assert!(certs.due(NOW + 7 * DAY));
        assert!(certs.next.not_before() <= certs.rotate_at);
        assert!(
            certs.current.not_after() > certs.rotate_at + 5 * DAY,
            "a client that pinned only the current one has days to fetch the list again"
        );
        for cert in [&certs.current, &certs.next] {
            assert!(cert.not_after() - cert.not_before() < 14 * DAY);
        }
    }

    #[test]
    fn a_rotation_serves_what_was_announced_and_announces_the_one_after() {
        let mut certs = Certs::fresh(NOW).unwrap();
        let gateway = PeerId::from_bytes([4u8; 32]);
        let before = certs.pins(gateway, 7844);
        certs.advance(NOW + 7 * DAY).unwrap();
        let after = certs.pins(gateway, 7844);
        assert_eq!(
            after.pins[0], before.pins[1],
            "the certificate now served is the one the last list named next"
        );
        assert_ne!(after.pins[1].sha256, before.pins[1].sha256);
        assert_eq!(certs.rotate_at, NOW + 14 * DAY);
        // Every hash a client could have pinned from the last list that is still served is in the new one.
        assert!(after
            .valid_at(NOW + 7 * DAY)
            .contains(&before.pins[1].sha256));
    }

    #[test]
    fn a_host_asleep_past_both_certificates_starts_over() {
        let mut certs = Certs::fresh(NOW).unwrap();
        let old = certs.pins(PeerId::from_bytes([4u8; 32]), 1);
        let woke = NOW + 40 * DAY;
        certs.advance(woke).unwrap();
        let new = certs.pins(PeerId::from_bytes([4u8; 32]), 1);
        assert!(new.pins.iter().all(|pin| !old.pins.contains(pin)));
        assert_eq!(new.valid_at(woke).len(), 2);
        assert_eq!(certs.rotate_at, woke + 7 * DAY);
    }

    fn store(name: &str) -> Store {
        let dir = std::path::PathBuf::from(".t").join(format!("dr{}-{name}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&dir);
        Store::open(&dir).unwrap()
    }

    #[test]
    fn a_restart_serves_the_certificates_it_kept_and_an_expired_file_starts_over() {
        use std::os::unix::fs::PermissionsExt;
        let store = store("kept");
        let gateway = PeerId::from_bytes([4u8; 32]);
        let first = Certs::open(&store, NOW).unwrap();
        let file = store.dir().join(CERTS_FILE);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the file holds private keys");

        // The next start, a day later: the same two certificates and the same rotation time.
        let again = Certs::open(&store, NOW + DAY).unwrap();
        assert_eq!(again.pins(gateway, 1), first.pins(gateway, 1));
        assert_eq!(again.rotate_at, first.rotate_at);

        // A rotation is kept too: the start after it serves what the rotation moved to.
        let mut rotated = again;
        rotated.advance(NOW + 7 * DAY).unwrap();
        rotated.keep(&store);
        let after = Certs::open(&store, NOW + 7 * DAY + 60).unwrap();
        assert_eq!(after.pins(gateway, 1), rotated.pins(gateway, 1));

        // A file whose current certificate has less than a day left is not worth serving: two new ones.
        let late = after.current.not_after() - 3600;
        let fresh = Certs::open(&store, late).unwrap();
        assert!(fresh
            .pins(gateway, 1)
            .pins
            .iter()
            .all(|pin| !after.pins(gateway, 1).pins.contains(pin)));

        // A file that is not ours, or that anyone else can read, is never served from.
        std::fs::write(&file, "{\"version\":9}").unwrap();
        let other = Certs::open(&store, late).unwrap();
        assert_ne!(other.pins(gateway, 1), fresh.pins(gateway, 1));
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let exposed = Certs::open(&store, late).unwrap();
        assert_ne!(exposed.pins(gateway, 1), other.pins(gateway, 1));
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!format!("{:?}", exposed.current).contains(&text[40..60]));
    }

    #[test]
    fn the_pins_list_is_signed_by_the_helpers_key_and_names_no_address() {
        let key = SecretKey::from_bytes(&[21u8; 32]);
        let certs = Certs::fresh(NOW).unwrap();
        let json = signed(&certs, &key, 7844);
        let file: PinsFile = serde_json::from_str(&json).unwrap();
        let gateway = peer_id(key.public());
        let pins = file.vouched(&gateway).expect("signed by the helper's key");
        assert_eq!(pins.port, 7844);
        assert_eq!(pins.pins[0].sha256, certs.current.fingerprint());
        assert_eq!(pins.pins[1].sha256, certs.next.fingerprint());
        assert_eq!(file.vouched(&PeerId::from_bytes([4u8; 32])), None);
        let fields: serde_json::Value = serde_json::from_str(&json).unwrap();
        let mut names: Vec<&String> = fields.as_object().unwrap().keys().collect();
        names.sort();
        assert_eq!(names, ["gateway", "pins", "port", "signature", "v"]);
        assert!(!json.contains('\n'));
    }
}
