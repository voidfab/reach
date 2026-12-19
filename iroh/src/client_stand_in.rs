//! The gateway's side for a client's own tests: loopback only, no relay.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use super::*;
use crate::attest::{AttestKind, AttestPolicy, Signed};
pub use crate::helper::Helper;
use crate::helper::{HelperOptions, Targets};
pub use crate::hop::Forwarder;
use crate::pairing::{now_secs, Grants, Role};
use reach_core::session::Found;

fn plan(alpns: Vec<Vec<u8>>) -> EndpointPlan {
    EndpointPlan {
        relays: RelayMap::empty(),
        ca: CaTlsConfig::default(),
        relay_only: false,
        alpns,
    }
}

fn loopback(endpoint: &Endpoint) -> Option<Gateway> {
    let port = sockets_of(endpoint)
        .into_iter()
        .find(SocketAddr::is_ipv4)?
        .port();
    let at = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    Some(Gateway(EndpointAddr::new(endpoint.id()).with_ip_addr(at)))
}

fn sockets_of(endpoint: &Endpoint) -> Vec<SocketAddr> {
    endpoint.bound_sockets()
}

/// An endpoint that accepts one protocol from anyone, with no accept rule: a test's own far end.
pub struct Door(Endpoint);

impl Door {
    pub async fn bind(alpn: &[u8]) -> Result<Door, OpenError> {
        crate::bind(plan(vec![alpn.to_vec()])).await.map(Door)
    }

    /// The door's address on loopback.
    pub fn gateway(&self) -> Result<Gateway, OpenError> {
        loopback(&self.0).ok_or_else(|| crate::open_error("socket", "no IPv4 socket"))
    }

    /// The next session dialed in.
    pub async fn accept(&self) -> Result<Arc<dyn Session>, OpenError> {
        let incoming = self
            .0
            .accept()
            .await
            .ok_or_else(|| crate::open_error("accept", "the door closed"))?;
        let conn = incoming
            .accept()
            .map_err(|err| crate::open_error("accept", err))?
            .await
            .map_err(|err| crate::open_error("handshake", err))?;
        Ok(Arc::new(IrohSession::new(conn)))
    }

    pub async fn close(&self) {
        self.0.close().await;
    }
}

/// A client endpoint with a key of its own, for one test's dials.
pub struct Dialer(Endpoint);

impl Dialer {
    pub async fn bind() -> Result<Dialer, OpenError> {
        crate::bind(plan(Vec::new())).await.map(Dialer)
    }

    pub async fn connect(
        &self,
        gateway: &Gateway,
        alpn: &[u8],
    ) -> Result<Arc<dyn Session>, OpenError> {
        let conn = self
            .0
            .connect(gateway.0.clone(), alpn)
            .await
            .map_err(|err| crate::open_error("connect", err))?;
        Ok(Arc::new(IrohSession::new(conn)))
    }

    pub async fn close(&self) {
        self.0.close().await;
    }
}

/// A gateway's paired list, to mint invitations from.
#[derive(Debug, Clone)]
pub struct Minter(Store);

impl Minter {
    pub fn open(state_root: &Path) -> Result<Minter, StoreError> {
        Store::open(state_root).map(Minter)
    }

    /// A fresh invitation for `label` with a voice-only client row, naming `gateway` as the address to dial.
    pub fn invitation(&self, label: &str, gateway: &Gateway) -> Result<String, StoreError> {
        let grants = Grants::from_words(Role::Client, &["voice"])
            .map_err(|_| StoreError::Corrupt("grants"))?;
        let token = self.0.mint_as(label, Role::Client, grants, now_secs())?;
        let invitation = crate::pairing::Invitation {
            token,
            gateway: gateway.0.clone(),
        };
        Ok(invitation.to_string())
    }
}

/// The reach helper with voice on and no relay, bridging to the gateway's loopback WebSocket port `ws`, over the
/// paired list `minter` mints from. Needs this crate's `voice` feature.
pub async fn helper(minter: &Minter, ws: SocketAddr) -> Result<Helper, OpenError> {
    let key = minter
        .0
        .secret_key()
        .map_err(|err| crate::open_error("key", err))?;
    let options = HelperOptions {
        targets: Targets {
            ws: Some(ws),
            ..Targets::default()
        },
        voice: true,
        ..HelperOptions::default()
    };
    Helper::spawn_opts(minter.0.clone(), key, plan(Vec::new()), options).await
}

/// The buffer sizes the same-host Unix transport sets on its sockets (a forwarder in front of it sets the same).
pub use crate::local::{RECV_BUFFER, SEND_BUFFER};

/// The Unix socket a same-host helper over `minter`'s paired list listens on.
pub fn helper_socket(minter: &Minter) -> PathBuf {
    crate::local::helper_socket(&minter.0)
}

/// [`helper`] with no relay and no IP transport: `socket`, its same-host Unix socket, is the only way in.
pub async fn helper_behind(
    minter: &Minter,
    ws: SocketAddr,
    socket: PathBuf,
) -> Result<Helper, OpenError> {
    let key = minter
        .0
        .secret_key()
        .map_err(|err| crate::open_error("key", err))?;
    let options = HelperOptions {
        targets: Targets {
            ws: Some(ws),
            ..Targets::default()
        },
        voice: true,
        same_host: Some(socket),
        ..HelperOptions::default()
    };
    let plan = EndpointPlan {
        relay_only: true,
        ..plan(Vec::new())
    };
    Helper::spawn_opts(minter.0.clone(), key, plan, options).await
}

/// The one device key the stand-in's forwarders attest with, and the one key its carrying helper pins:
/// every admit re-checks a hop row against today's pins, so the helper that serves the row must pin the key that
/// attested it, as an operator pins a YubiKey's.
fn stand_in_attester() -> SecretKey {
    SecretKey::from_bytes(&[0x5A; 32])
}

/// The sensitive policy that pins [`stand_in_attester`] alone.
fn stand_in_policy() -> AttestPolicy {
    AttestPolicy {
        keys: vec![stand_in_attester().public().as_bytes().to_vec()],
        ..AttestPolicy::sensitive()
    }
}

/// [`helper`] that also serves `vulpine/hop/1` and `vulpine/forwarders/1`: with `socket`, behind
/// its same-host Unix socket alone, as [`helper_behind`].
pub async fn helper_carrying(
    minter: &Minter,
    ws: SocketAddr,
    socket: Option<PathBuf>,
) -> Result<Helper, OpenError> {
    let key = minter
        .0
        .secret_key()
        .map_err(|err| crate::open_error("key", err))?;
    let plan = EndpointPlan {
        relay_only: socket.is_some(),
        ..plan(Vec::new())
    };
    let options = HelperOptions {
        targets: Targets {
            ws: Some(ws),
            ..Targets::default()
        },
        voice: true,
        hop: true,
        same_host: socket,
        policy: stand_in_policy(),
        ..HelperOptions::default()
    };
    Helper::spawn_opts(minter.0.clone(), key, plan, options).await
}

/// A forwarder for a test: a new key paired as `label` on `minter`'s list and allowed to carry the
/// row `carries`, holding a session to the gateway at `gateway`. A `hop` grant needs an attested row; the proof
/// here is signed by [`stand_in_attester`], a test's stand-in for the device's hardware key, which the carrying helper pins.
pub async fn forwarder(
    minter: &Minter,
    gateway: &Gateway,
    label: &str,
    carries: &str,
) -> Result<Forwarder, OpenError> {
    let refused = |what: &'static str| crate::open_error("forwarder", what);
    let key = SecretKey::generate();
    let grant = format!("hop:{carries}");
    let grants =
        Grants::from_words(Role::Client, &[grant.as_str()]).map_err(|_| refused("grant"))?;
    let token = minter
        .0
        .mint_as(label, Role::Client, grants, now_secs())
        .map_err(|_| refused("mint"))?;
    let said = crate::attest::statement(key.public(), gateway.0.id, &token);
    let device = stand_in_attester();
    let signed = Signed {
        kind: AttestKind::Ed25519,
        public_key: device.public().as_bytes().to_vec(),
        signature: device.sign(&said).to_bytes().to_vec(),
    };
    minter
        .0
        .redeem_with(
            &token,
            key.public(),
            &said,
            Some(&signed),
            // The stand-in's own device key is the one pinned key, here and at the helper.
            &stand_in_policy(),
            now_secs(),
        )
        .map_err(|_| refused("pair"))?;
    Forwarder::spawn(key, plan(Vec::new()), gateway.0.clone()).await
}

/// What a browse of this machine would list for `forwarder`: its public tag and its loopback address.
pub fn found(forwarder: &Forwarder) -> Option<Found> {
    let port = sockets_of(forwarder.endpoint())
        .into_iter()
        .find(SocketAddr::is_ipv4)?
        .port();
    let at = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    Some(Found {
        label: "Vulpine reach".to_string(),
        tag: peer_id(forwarder.endpoint().id()).tag(),
        hints: vec![reach_core::session::Hint {
            route: ROUTE_KIND,
            addr: at.to_string(),
        }],
    })
}

/// A test's own endpoint plan as a client's (a local test relay needs a plan [`Gateway::plan`] does not make).
#[doc(hidden)]
pub fn plan_of(plan: EndpointPlan) -> Plan {
    Plan(plan)
}

/// `helper` at the address it gives a client to dial: its key and its home relay.
pub fn relayed(helper: &Helper) -> Gateway {
    Gateway(helper.dial_addr())
}

/// `helper`'s key with no address at all (a test names the addresses: [`Gateway::at`]).
pub fn bare(helper: &Helper) -> Gateway {
    Gateway(EndpointAddr::new(helper.endpoint().id()))
}

/// The sockets `helper` is bound on.
pub fn sockets(helper: &Helper) -> Vec<SocketAddr> {
    sockets_of(helper.endpoint())
}

/// `helper`'s address on loopback.
pub fn gateway(helper: &Helper) -> Option<Gateway> {
    loopback(helper.endpoint())
}

/// How old a test's scratch folder must be before [`sweep_scratch`] removes it.
pub const SCRATCH_KEPT: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Remove the folders directly under `root` (a crate's `.t`) last changed more than `older_than` ago, and say how
/// many went. The reach tests each make a scratch folder there and a failing test leaves its own to be read, so
/// without this the folder grows with every run. Never fails: what cannot be read or removed is left.
pub fn sweep_scratch(root: &Path, older_than: std::time::Duration) -> usize {
    let Ok(entries) = std::fs::read_dir(root) else {
        return 0;
    };
    let mut gone = 0;
    for entry in entries.flatten() {
        // A real folder only: a link is never followed and a file is left.
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|at| at.elapsed().ok())
            .is_some_and(|age| age > older_than);
        if meta.is_dir() && old && std::fs::remove_dir_all(entry.path()).is_ok() {
            gone += 1;
        }
    }
    gone
}

/// [`sweep_scratch`] of this crate's `.t` for folders older than [`SCRATCH_KEPT`], once in a process: what every
/// test's scratch helper calls first, so each test binary clears what older runs left.
pub fn sweep_scratch_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        sweep_scratch(Path::new(".t"), SCRATCH_KEPT);
    });
}
