//! The relay door: a browser's way to a gateway at home, through a machine with a public address.
//!
//! A relay is a paired device with a public address. It listens on the doors' UDP ports, holds one
//! `vulpine/door/1` session to the gateway it is paired with, and passes every packet a browser sends it,
//! untouched. It ends no connection and holds no certificate: what it carries is sealed between the browser and
//! the gateway's home door.
//!
//! - [`DoorRelay`] is the relay.
//! - [`pair`] redeems an invitation, with the attestation a `door` row needs ([`attest::CommandAttester`]).
//! - [`store::Store`] is the relay's folder: its key and the gateway it paired with.
//! - [`leg`] is one session's two sides, which the gateway's helper shares.
//! - [`cli`] is the relay at the command line: the binary `vulpine-door-relay`.
//! - [`Plan`] and [`bind`] bind the relay's endpoint.
//!
//! The crate is small so that a machine can build it alone: it names `reach_core` and nothing else of the
//! repository. No key and no address is logged, and none is put into an error but what iroh's own words for a
//! failed bind or dial may name.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};

use iroh::endpoint::presets;
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, RelayMap, RelayMode, SecretKey};

pub mod attest;
pub mod cli;
pub mod leg;
pub mod pair;
mod relay;
mod share;
pub mod store;

pub use pair::{pair, Invitation, PairError};
pub use reach_core::door_relay::Kind;
pub use reach_core::roles::DOOR_ALPN;
pub use reach_core::OpenError;
pub use relay::DoorRelay;

/// On in cargo test builds only, so a test binary never listens on a wildcard address.
pub const LOOPBACK_ONLY: bool = cfg!(feature = "loopback-only");

pub(crate) fn open_error(stage: &str, err: impl fmt::Display) -> OpenError {
    OpenError::new(reach_core::path::route::IROH, format!("{stage}: {err}"))
}

/// How the relay's endpoint is bound: which iroh relays it homes on, how it trusts their certificates, and
/// whether direct paths are allowed.
#[derive(Clone)]
pub struct Plan {
    pub relays: RelayMap,
    pub ca: CaTlsConfig,
    /// No IP transport: every byte to the gateway goes through an iroh relay.
    pub relay_only: bool,
}

impl Plan {
    /// The plan that reaches `gateway`: its home relay when it names one, direct addresses alone when it names
    /// only those. None when it names neither.
    pub fn toward(gateway: &EndpointAddr) -> Option<Plan> {
        let relays = match gateway.relay_urls().next().cloned() {
            Some(relay) => RelayMap::from_iter([relay]),
            None if gateway.ip_addrs().next().is_some() => RelayMap::empty(),
            None => return None,
        };
        Some(Plan {
            relays,
            ca: CaTlsConfig::default(),
            relay_only: false,
        })
    }
}

/// Bind the relay's endpoint with its long-lived key: no address-lookup service, only the relays in `plan`.
pub async fn bind(plan: Plan, key: SecretKey) -> Result<Endpoint, OpenError> {
    let no_relay = plan.relays.is_empty();
    let builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(plan.relays))
        .ca_tls_config(plan.ca)
        .secret_key(key);
    let builder = if no_relay {
        builder.clear_relay_transports()
    } else {
        builder
    };
    let builder = if plan.relay_only {
        builder.clear_ip_transports()
    } else if LOOPBACK_ONLY {
        builder
            .clear_ip_transports()
            .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .map_err(|err| open_error("bind", err))?
    } else {
        builder
    };
    // One bind at a time in this process: two overlapping binds crash in macOS's interface walk.
    static BIND: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _one_at_a_time = BIND.lock().await;
    builder.bind().await.map_err(|err| open_error("bind", err))
}
