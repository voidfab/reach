//! The gateway host's helper — the accept rule, the
//! pairing exchange on `vulpine/pair/1`, revocation that closes live connections, and the client's `pair` call.
//!
//! - **The accept rule** is [`Gate`], an iroh [`EndpointHooks`] whose `after_handshake` runs once the TLS handshake
//!   has proved the remote's `EndpointId` and before the connection reaches any protocol handler: an incoming
//!   connection whose key is not on the paired list is closed with [`UNPAIRED`], so not one byte of its protocol is
//!   read. `vulpine/pair/1` is the one exception; its handler accepts only a live invitation.
//! - **Revocation** ([`Gate::revoke`]) removes the key from the paired list and then closes every live connection of
//!   that key with [`REVOKED`]. The gate keeps a weak handle per accepted connection (never a strong one, which would
//!   keep it alive) and registers it under the same lock the paired check runs under, so a connection is either
//!   refused or registered and closed: none slips between the check and the revoke. A one-shot host `revoke`
//!   writes the paired list and then pokes the running helper's control socket (`refresh`), which closes every live
//!   connection whose key left the list.
//! - **Roles**: the accept rule looks up `(remote key, ALPN)` and admits only a paired key whose row grants that
//!   ALPN; a paired key asking for an ALPN its row lacks is closed with [`ROLE`] before a byte. On `vulpine/quic/1` and
//!   `vulpine/tcp/1` the stream header's service is checked against the row again before anything is dialed.
//! - **Custody**: under `[reach] attest = "sensitive"` a row whose role or grants need a hardware attestation
//!   (brain, agent-signer, any tcp grant) and has none, a pre-custody row among them, is closed with [`CUSTODY`] before
//!   a byte.
//! - **Agent keys**: an unpaired key may also open `vulpine/delegate/1` ([`crate::delegate`]); a key that
//!   presented a valid delegation there is admitted ONCE on its delegated ALPN (the one-shot admission is spent), its
//!   streams may name the delegated service only, and revoking the signer voids its admissions and closes its live
//!   delegated connections with [`REVOKED`].
//! - **Presence**: `vulpine/presence/1` (iroh-gossip, [`crate::presence`]) is admitted for any paired,
//!   admissible row whatever its role: it carries signed beats, never a byte to a service, and the beats themselves are
//!   checked against the paired list again. An unpaired key is closed before a byte, as on every ALPN.
//! - **Same host**: with [`HelperOptions::same_host`] the one endpoint also listens on a Unix socket
//!   ([`crate::local`]); a connection arriving there passes this same gate, so a local key is admitted, refused and
//!   revoked exactly as a remote one.
//! - **Voice**: with [`HelperOptions::voice`] the router serves `vulpine/voice/1` ([`crate::voice`]), bridged
//!   to the gateway's loopback ws port (`targets.ws`) in a build with the `voice` feature; the gate admits it like any
//!   ALPN, for a row that grants `voice` (client rows only, a new client's default), and never by delegation.
//! - **Agent sessions**: `vulpine/mcp/1` ([`crate::mcp`]) is delegated-only: any paired key asking
//!   for it is closed with [`ROLE`] before a byte; only a one-shot delegated admission opens a session.
//! - **Asset packs**: with `blobs.enabled` ([`Helper::spawn_blobs`]) the router serves
//!   `vulpine/blobs/1` ([`crate::blobs`]); the gate admits it like any ALPN, for a client row that grants `blobs`
//!   (never by default, never delegated), so a paired key without it is closed with [`ROLE`] before a byte.
//! - **Pairing**: the client opens one stream on `vulpine/pair/1`, writes the 32-byte token, then an optional
//!   attestation ([`crate::attest::Signed::encode`]), and finishes; the helper answers one line, `ok <label>` or
//!   `no <reason>`, and the client stores the gateway's address. An older client sends the token alone and is read as
//!   offering no attestation.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};

/// What the accept rule decided for one connection: the contract crate's.
pub(crate) use reach_core::accept::Admission;

use crate::attest::{statement, AttestPolicy, Signed, MAX_ATTESTATION};
use crate::delegate::{DelegateHandler, MAX_LIVE_SECS};
use crate::limits::streams_at_once;
use crate::pairing::{now_secs, Refusal, Store, Token};
use crate::roles::DELEGATE_ALPN;
use crate::{open_error, Bridge, EndpointPlan, OpenError, Proto, Target};

pub use crate::gate::{Changed, Gate};

pub use crate::control::{
    poke_blobs_share, poke_came, poke_delegations, poke_door_pins, poke_door_rtc_port,
    poke_refresh, poke_wake_sign, DoorControl, PinsSource, ShareReply,
};
pub use crate::helper_pair::{pair, pair_attested, pair_exchange, pair_exchange_path, PairError};

/// The pairing ALPN.
pub use reach_core::alpn::PAIR_ALPN;

/// The close code for a paired row that needs a hardware attestation and has none (a pre-custody row: re-pair).
pub use reach_core::close::CUSTODY;
/// The close code for a live connection whose key was just revoked.
pub use reach_core::close::REVOKED;
/// The close code for a paired key asking for an ALPN its row does not grant.
pub use reach_core::close::ROLE;
/// The close code for a connection from a key that is not paired.
pub use reach_core::close::UNPAIRED;
/// The close code the pairing exchange ends with.
pub const PAIRED_DONE: u32 = 0;

/// How long the pairing exchange may take before the helper drops it.
pub const PAIR_TIMEOUT: Duration = Duration::from_secs(10);

/// The helper's answer to one pairing request, whichever way it came in (the iroh carrier or a door): `bytes` is the
/// 32-byte token and, since custody, an optional attestation, or (through a door only) a passkey. One line,
/// `ok <label>` or `no <reason>`; None when there is no whole token to answer.
///
/// A passkey makes a row named by the passkey's own key, never by `client`: the key that opened the pairing
/// session only carried the message.
pub fn pair_reply(
    store: &Store,
    policy: &AttestPolicy,
    client: EndpointId,
    gateway: EndpointId,
    bytes: &[u8],
    door: bool,
) -> Option<String> {
    use reach_core::passkey::{PairBlock, PAIR_TAG};
    let (token, rest) = bytes.split_first_chunk::<32>()?;
    let token = Token(*token);
    let redeemed = match rest {
        [PAIR_TAG, ..] if !door => Err(Refusal::PasskeyOff),
        [PAIR_TAG, ..] => PairBlock::decode(rest)
            .ok_or(Refusal::PasskeyInvalid)
            .and_then(|block| store.redeem_passkey(&token, &block, now_secs())),
        _ => {
            // Bytes after the token that are not one well-formed attestation read as an invalid one, never as none.
            let offered = match rest {
                [] => Ok(None),
                more => Signed::decode(more)
                    .map(Some)
                    .ok_or(Refusal::AttestationInvalid),
            };
            let said = statement(client, gateway, &token);
            offered.and_then(|offered| {
                store.redeem_with(&token, client, &said, offered.as_ref(), policy, now_secs())
            })
        }
    };
    Some(match redeemed {
        Ok(label) => format!("ok {label}\n"),
        Err(refusal) => format!("no {}\n", refusal.word()),
    })
}

/// The helper's side of `vulpine/pair/1`: one token (and an optional attestation) in, one line out.
#[derive(Debug, Clone)]
pub struct PairHandler {
    store: Store,
    /// This helper's own EndpointId: the attestation statement names it.
    gateway: EndpointId,
    policy: AttestPolicy,
}

impl PairHandler {
    pub fn new(store: Store, gateway: EndpointId, policy: AttestPolicy) -> Self {
        Self {
            store,
            gateway,
            policy,
        }
    }
}

impl ProtocolHandler for PairHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let client = connection.remote_id();
        let exchange = async {
            let (mut send, mut recv) = connection.accept_bi().await.ok()?;
            let bytes = recv.read_to_end(32 + MAX_ATTESTATION).await.ok()?;
            let reply = pair_reply(
                &self.store,
                &self.policy,
                client,
                self.gateway,
                &bytes,
                false,
            )?;
            send.write_all(reply.as_bytes()).await.ok()?;
            send.finish().ok()?;
            // Wait for the client to read the line and close (or for the timeout).
            let _closed = connection.closed().await;
            Some(())
        };
        let _done = tokio::time::timeout(PAIR_TIMEOUT, exchange).await;
        connection.close(VarInt::from_u32(PAIRED_DONE), b"");
        Ok(())
    }
}

/// Where the helper bridges each protocol; a protocol with no target is not served (its ALPN is refused at the
/// handshake).
#[derive(Debug, Clone, Default)]
pub struct Targets {
    /// `vulpine/ws/1`: the gateway's loopback ws port.
    pub ws: Option<SocketAddr>,
    /// Layer-1 Unix socket (`gateway-ws.sock`) when present on the gateway host.
    pub ws_socket: Option<std::path::PathBuf>,
    /// `vulpine/relay/1`: `relay-bridge`'s loopback endpoint.
    pub relay: Option<SocketAddr>,
    /// `vulpine/quic/1`: the closed service table.
    pub services: BTreeMap<String, SocketAddr>,
    /// `vulpine/tcp/1`: the fixed TCP allow-list, name to loopback port (`ssh` -> 127.0.0.1:22 first).
    pub tcp: BTreeMap<String, SocketAddr>,
}

/// Whether the helper serves `vulpine/delegate/1` (`[reach] delegations`, off by default) and how long a delegated
/// connection may outlive its delegation (`[reach] delegate_max_live`, at most [`MAX_LIVE_SECS`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delegations {
    pub enabled: bool,
    pub max_live: Duration,
}

impl Default for Delegations {
    fn default() -> Self {
        Delegations {
            enabled: false,
            max_live: Duration::from_secs(MAX_LIVE_SECS),
        }
    }
}

/// One more protocol a helper serves behind its gate: an ALPN and a handler, cloned for each helper spawned with it.
#[derive(Clone)]
pub struct Served {
    pub alpn: &'static [u8],
    make: std::sync::Arc<dyn Fn() -> Box<dyn iroh::protocol::DynProtocolHandler> + Send + Sync>,
}

impl Served {
    /// Serve `handler` on `alpn`.
    pub fn new<H: ProtocolHandler + Clone>(alpn: &'static [u8], handler: H) -> Self {
        Served {
            alpn,
            make: std::sync::Arc::new(move || Box::new(handler.clone())),
        }
    }

    fn handler(&self) -> Box<dyn iroh::protocol::DynProtocolHandler> {
        (self.make)()
    }
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Served({})", String::from_utf8_lossy(self.alpn))
    }
}

/// What a helper serves besides pairing (see [`Helper::spawn_opts`]).
#[derive(Debug, Clone)]
pub struct HelperOptions {
    pub targets: Targets,
    /// Attestations; `attest = "sensitive"` by default.
    pub policy: AttestPolicy,
    /// `vulpine/delegate/1`; off by default.
    pub delegations: Delegations,
    /// `vulpine/presence/1`; off by default.
    pub presence: bool,
    /// The Unix socket same-host clients reach the helper on (`[reach] same_host`); None (the default): none.
    pub same_host: Option<std::path::PathBuf>,
    /// Serve `vulpine/voice/1` (`[reach] voice`); off by default. Bridged to `targets.ws`, the gateway's
    /// loopback ws port, and only in a build with the `voice` feature (spawning fails otherwise).
    pub voice: bool,
    /// `[reach] helper_relay_command`: `vulpine/relay/1` runs this program per stream (`relay-bridge` over stdio) in
    /// place of `targets.relay`'s loopback port; None (the default): `targets.relay` decides.
    pub relay_command: Option<crate::ChildCommand>,
    /// `[reach] helper_port`: bind the IPv4 and IPv6 transports on this UDP port (all interfaces) so the
    /// direct addresses an invitation and a phone's record carry outlive a helper restart; a taken port falls back to
    /// a random one. None (the options' default; the settings default to [`crate::settings::DEFAULT_HELPER_PORT`]):
    /// a random port.
    pub port: Option<u16>,
    /// Protocols served beside the helper's own, each behind the same gate (empty by default). The helper binary
    /// adds the relay door's `vulpine/door/1` here, so this library names no relay crate.
    pub served: Vec<Served>,
    /// `hop`: serve `vulpine/hop/1` to rows that grant it, take carried connections, and answer
    /// `vulpine/forwarders/1`; off by default.
    pub hop: bool,
}

impl Default for HelperOptions {
    fn default() -> Self {
        HelperOptions {
            targets: Targets::default(),
            policy: AttestPolicy::sensitive(),
            delegations: Delegations::default(),
            presence: false,
            same_host: None,
            voice: false,
            relay_command: None,
            port: None,
            hop: false,
            served: Vec::new(),
        }
    }
}

/// The running helper: one endpoint with the gate installed and a router serving pairing plus the bridged ALPNs.
pub struct Helper {
    router: Router,
    gate: Gate,
    /// The presence listener and its kept beats, when `[reach] presence = true`.
    presence: Option<(crate::presence::Listener, crate::presence::Presence)>,
    /// The voice bridge's counts, when `[reach] voice = true`.
    voice: Option<crate::voice::ServeStats>,
    /// The bridge itself, for a door that serves voice on its own sessions.
    #[cfg(feature = "voice")]
    voice_handler: Option<crate::voice::bridge::VoiceHandler>,
    /// The MCP counts, when `[reach] mcp = true`.
    mcp: Option<crate::mcp::McpStats>,
    /// The ACP counts, when `vulpine/acp/1` is served.
    acp: Option<crate::acp::AcpStats>,
    /// The asset-pack provider, when `[reach] blobs = true`.
    blobs: Option<crate::blobs::Provider>,
    /// The hop carrier, when the helper serves `vulpine/hop/1`.
    hop: Option<crate::hop::HopCarrier>,
    /// The loopback sockets open toward the gateway, and whose each is.
    came: crate::came::Came,
}

impl Helper {
    /// [`Helper::spawn_with`] under `attest = "sensitive"` (the default).
    pub async fn spawn(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        targets: Targets,
    ) -> Result<Self, OpenError> {
        Self::spawn_with(store, key, plan, targets, AttestPolicy::sensitive()).await
    }

    /// Bind the helper's endpoint with `key` (the unsealed key in production) and serve, asking attestations by
    /// `policy`.
    pub async fn spawn_with(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        targets: Targets,
        policy: AttestPolicy,
    ) -> Result<Self, OpenError> {
        Self::spawn_delegating(store, key, plan, targets, policy, Delegations::default()).await
    }

    /// [`Helper::spawn_with`], serving `vulpine/delegate/1` when `delegations.enabled` (off by default).
    pub async fn spawn_delegating(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        targets: Targets,
        policy: AttestPolicy,
        delegations: Delegations,
    ) -> Result<Self, OpenError> {
        Self::spawn_full(store, key, plan, targets, policy, delegations, false).await
    }

    /// [`Helper::spawn_delegating`], also serving fleet presence (`vulpine/presence/1`) when `presence`.
    pub async fn spawn_full(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        targets: Targets,
        policy: AttestPolicy,
        delegations: Delegations,
        presence: bool,
    ) -> Result<Self, OpenError> {
        let options = HelperOptions {
            targets,
            policy,
            delegations,
            presence,
            same_host: None,
            voice: false,
            relay_command: None,
            port: None,
            hop: false,
            served: Vec::new(),
        };
        Self::spawn_opts(store, key, plan, options).await
    }

    /// Bind the helper's endpoint with `key` and serve what `options` names; with `options.same_host`, the same
    /// endpoint also listens on that Unix socket ([`crate::local`]), behind the same gate. A live socket at that path
    /// (another running helper) fails the bind; it is never stolen.
    pub async fn spawn_opts(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        options: HelperOptions,
    ) -> Result<Self, OpenError> {
        Self::spawn_mcp(store, key, plan, options, crate::mcp::McpOptions::default()).await
    }

    /// [`Helper::spawn_opts`], also serving `vulpine/mcp/1` when `mcp.enabled` (off by default).
    pub async fn spawn_mcp(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        options: HelperOptions,
        mcp: crate::mcp::McpOptions,
    ) -> Result<Self, OpenError> {
        Self::spawn_blobs(store, key, plan, options, mcp, Default::default()).await
    }

    /// [`Helper::spawn_mcp`], also serving `vulpine/blobs/1` from `<reach state>/blobs/store/` when `blobs.enabled`
    /// (off by default).
    pub async fn spawn_blobs(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        options: HelperOptions,
        mcp: crate::mcp::McpOptions,
        blobs: crate::blobs::BlobsOptions,
    ) -> Result<Self, OpenError> {
        Self::spawn_acp(
            store,
            key,
            plan,
            options,
            mcp,
            blobs,
            crate::acp::AcpOptions::default(),
        )
        .await
    }

    /// [`Helper::spawn_blobs`], also serving `vulpine/acp/1` when `acp.enabled` (off by default).
    pub async fn spawn_acp(
        store: Store,
        key: SecretKey,
        plan: EndpointPlan,
        options: HelperOptions,
        mcp: crate::mcp::McpOptions,
        blobs: crate::blobs::BlobsOptions,
        acp: crate::acp::AcpOptions,
    ) -> Result<Self, OpenError> {
        mcp.check()?;
        acp.check()?;
        let blobs = match blobs.enabled {
            true => Some(
                crate::blobs::Provider::open(
                    &crate::blobs::Provider::dir_in(store.dir()),
                    blobs.max_bytes,
                )
                .await
                .map_err(|err| open_error("blobs", err))?,
            ),
            false => None,
        };
        let HelperOptions {
            targets,
            policy,
            delegations,
            presence,
            same_host,
            voice,
            relay_command,
            port,
            hop,
            served,
        } = options;
        let came = crate::came::Came::new();
        // The voice bridge needs the codec build and the gateway's loopback port; checked before anything binds.
        #[cfg(feature = "voice")]
        let voice = voice
            .then(|| crate::voice::bridge_for(targets.ws))
            .transpose()?
            .map(|handler| handler.naming(came.clone()));
        #[cfg(not(feature = "voice"))]
        let voice: Option<std::convert::Infallible> = if voice {
            return Err(open_error("voice", crate::voice::NO_VOICE_BUILD));
        } else {
            None
        };
        let gateway = key.public();
        // Say at start how many paired rows today's pins no longer admit, so a re-check is never silent.
        crate::helper_log::unpinned_rows(&store, &policy);
        let gate = Gate::with_delegation(store.clone(), policy.clone(), delegations.max_live);
        // A carrier binds once, so each try at binding gets its own; the one that bound is kept.
        let hop_carrier = Mutex::new(None);
        // The router sets the endpoint's ALPNs to the protocols it serves; anything else is refused at the handshake.
        let make = |port: Option<u16>| -> Result<iroh::endpoint::Builder, OpenError> {
            let mut builder = crate::builder(plan.clone())
                .secret_key(key.clone())
                .hooks(gate.clone());
            if let Some(port) = port {
                // Both families on the one port, so every direct address a phone's record keeps
                // (IPv6 too) outlives a restart.
                // A test build (`loopback-only`) holds the pinned port on both loopbacks, not both wildcards.
                let (a4, a6) = if crate::LOOPBACK_ONLY {
                    (std::net::Ipv4Addr::LOCALHOST, std::net::Ipv6Addr::LOCALHOST)
                } else {
                    (
                        std::net::Ipv4Addr::UNSPECIFIED,
                        std::net::Ipv6Addr::UNSPECIFIED,
                    )
                };
                let v4 = std::net::SocketAddr::from((a4, port));
                let v6 = std::net::SocketAddr::from((a6, port));
                if crate::LOOPBACK_ONLY {
                    // `builder` already holds an ephemeral loopback transport; the pinned pair replaces it.
                    builder = builder.clear_ip_transports();
                }
                // A test build also holds the loopback interface's link-local address when it has
                // one, so a test can reach the helper on two addresses of one interface (tests/voice_deaf.rs), as a
                // product build's wildcard socket lets a home network do. Not a wildcard, and never off loopback.
                // It goes in before `::1`: iroh takes no further IPv6 address once one is the default route.
                if let Some(local) =
                    crate::loopback_link_local(port).filter(|_| crate::LOOPBACK_ONLY)
                {
                    let opts = iroh::endpoint::BindOpts::default()
                        .set_prefix_len(128)
                        .set_is_required(false);
                    builder = builder
                        .bind_addr_with_opts(std::net::SocketAddr::V6(local), opts)
                        .map_err(|err| open_error("helper_port", err))?;
                }
                builder = builder
                    .bind_addr(v4)
                    .and_then(|b| b.bind_addr(v6))
                    .map_err(|err| open_error("helper_port", err))?;
            }
            if let Some(path) = &same_host {
                builder =
                    builder.add_custom_transport(crate::local::UnixTransport::new(path.clone()));
            }
            if hop {
                let carrier = crate::hop::HopCarrier::new();
                builder = builder.add_custom_transport(carrier.transport());
                *hop_carrier.lock().unwrap_or_else(PoisonError::into_inner) = Some(carrier);
            }
            Ok(builder)
        };
        let endpoint = match crate::bind_gate::bind(make(port)?).await {
            Ok(endpoint) => endpoint,
            // The fixed port is taken (another helper on this host): a random port, as before the pin.
            Err(_taken) if port.is_some() => {
                eprintln!("vulpine-reach: helper_port is taken; this helper binds a random port");
                crate::bind_gate::bind(make(None)?)
                    .await
                    .map_err(|err| open_error("bind", err))?
            }
            Err(err) => return Err(open_error("bind", err)),
        };
        // The gossip actor on the presence ALPN, behind the same gate; the listener checks every beat.
        let gossip = presence.then(|| crate::presence::gossip(&endpoint, true));
        let kept = presence.then(|| {
            crate::presence::Presence::new(
                store.clone(),
                crate::presence::topic_for(gateway),
                policy.clone(),
            )
        });
        let mut router =
            Router::builder(endpoint).accept(PAIR_ALPN, PairHandler::new(store, gateway, policy));
        // Unserved, the ALPN is refused at the handshake and no delegation is accepted (the rollback).
        if delegations.enabled {
            router = router.accept(DELEGATE_ALPN, DelegateHandler::new(gate.clone(), gateway));
        }
        if let Some(gossip) = &gossip {
            router = router.accept(crate::presence::PRESENCE_ALPN, gossip.clone());
        }
        if let Some(ws_sock) = targets.ws_socket {
            let bridge = Bridge::new(Target::OneUnix(ws_sock))
                .serving(streams_at_once(Proto::Ws))
                .naming(came.clone());
            router = router.accept(Proto::Ws.alpn(), bridge);
        } else if let Some(ws) = targets.ws {
            let bridge = Bridge::new(Target::One(ws))
                .serving(streams_at_once(Proto::Ws))
                .naming(came.clone());
            router = router.accept(Proto::Ws.alpn(), bridge);
        }
        // The relay's iroh route: `relay-bridge` per stream over stdio, else a loopback port.
        if let Some(command) = relay_command {
            let bridge =
                Bridge::new(Target::Command(command)).serving(streams_at_once(Proto::Relay));
            router = router.accept(Proto::Relay.alpn(), bridge);
        } else if let Some(relay) = targets.relay {
            let bridge = Bridge::new(Target::One(relay)).serving(streams_at_once(Proto::Relay));
            router = router.accept(Proto::Relay.alpn(), bridge);
        }
        // The stream header's service is checked against the remote key's row, as well as the closed table.
        if !targets.services.is_empty() {
            router = router.accept(
                Proto::Quic.alpn(),
                Bridge::with_check(
                    Target::Services(targets.services),
                    gate.service_check(Proto::Quic),
                )
                .serving(streams_at_once(Proto::Quic)),
            );
        }
        // The gate's after_handshake runs before this handler too: an unpaired key, or one whose row does not grant
        // vulpine/tcp/1, never reaches the allow-list.
        if !targets.tcp.is_empty() {
            router = router.accept(
                Proto::Tcp.alpn(),
                Bridge::with_check(
                    Target::Services(targets.tcp),
                    gate.service_check(Proto::Tcp),
                )
                .serving(streams_at_once(Proto::Tcp)),
            );
        }
        // Unserved (the default, the rollback), vulpine/hop/1 is refused at the handshake and nothing is carried.
        let hop_carrier = hop_carrier
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(carrier) = &hop_carrier {
            gate.set_hop(carrier.clone());
            let server = crate::hop::HopServer::new(gate.clone(), carrier.clone());
            router = router.accept(crate::hop::HOP_ALPN, server);
            // Who may carry the asking key, to any paired row.
            let list = crate::hop::list::ForwardersServer::new(gate.clone());
            router = router.accept(crate::hop::list::FORWARDERS_ALPN, list);
        }
        // What the caller adds (the binary's relay door); an ALPN nobody added is refused at the handshake.
        for extra in served {
            router = router.accept(extra.alpn, extra.handler());
        }
        // Unserved, vulpine/voice/1 is refused at the handshake (the rollback). Served, it is the gateway bridge.
        #[cfg(feature = "voice")]
        if let Some(handler) = &voice {
            router = router.accept(crate::voice::VOICE_ALPN, handler.clone());
        }
        // Unserved (`[reach] mcp = false`, the rollback), vulpine/mcp/1 is refused at the handshake.
        if mcp.enabled {
            gate.set_mcp_caps(mcp.machine_sessions, mcp.sessions);
        }
        let mcp = mcp
            .enabled
            .then(|| crate::mcp::McpHandler::new(gate.clone(), mcp));
        if let Some(handler) = &mcp {
            router = router.accept(crate::roles::MCP_ALPN, handler.clone());
        }
        // Unserved by default; when enabled, serves `vulpine/acp/1` under `Role::Client` / `"acp"`.
        let acp = acp.enabled.then(|| crate::acp::AcpHandler::new(acp));
        if let Some(handler) = &acp {
            router = router.accept(crate::acp::ACP_ALPN, handler.clone());
        }
        // Unserved (`[reach] blobs = false`, the rollback), vulpine/blobs/1 is refused at the handshake.
        if let Some(provider) = &blobs {
            router = router.accept(crate::blobs::BLOBS_ALPN, provider.handler());
        }
        #[cfg(feature = "voice")]
        let voice_handler = voice.clone();
        #[cfg(feature = "voice")]
        let voice = voice
            .as_ref()
            .map(crate::voice::bridge::VoiceHandler::stats);
        #[cfg(not(feature = "voice"))]
        let voice = voice.map(|never| match never {});
        let router = router.spawn();
        let presence = match (gossip, kept) {
            (Some(gossip), Some(kept)) => {
                let listener = crate::presence::Listener::spawn(&gossip, kept.clone()).await?;
                Some((listener, kept))
            }
            _ => None,
        };
        Ok(Self {
            router,
            gate,
            presence,
            voice,
            #[cfg(feature = "voice")]
            voice_handler,
            mcp: mcp.map(|handler| handler.stats()),
            acp: acp.map(|handler| handler.stats()),
            blobs,
            hop: hop_carrier,
            came,
        })
    }

    /// The hop carrier's counts, when `vulpine/hop/1` is served.
    pub fn hop(&self) -> Option<&crate::hop::HopCarrier> {
        self.hop.as_ref()
    }

    /// The kept beats, when presence is served.
    pub fn presence(&self) -> Option<&crate::presence::Presence> {
        self.presence.as_ref().map(|(_, kept)| kept)
    }

    /// The voice bridge's counts, when voice is served.
    pub fn voice_counts(&self) -> Option<crate::voice::ServeCounts> {
        self.voice.as_ref().map(crate::voice::ServeStats::counts)
    }

    /// The MCP sessions' counts, when `vulpine/mcp/1` is served.
    pub fn mcp_counts(&self) -> Option<crate::mcp::McpCounts> {
        self.mcp.as_ref().map(crate::mcp::McpStats::counts)
    }

    /// The ACP sessions' counts, when `vulpine/acp/1` is served.
    pub fn acp_counts(&self) -> Option<crate::acp::AcpCounts> {
        self.acp.as_ref().map(crate::acp::AcpStats::counts)
    }

    /// The asset-pack provider, when `vulpine/blobs/1` is served.
    pub fn blobs(&self) -> Option<&crate::blobs::Provider> {
        self.blobs.as_ref()
    }

    /// The voice bridge, when `[reach] voice = true`.
    #[cfg(feature = "voice")]
    pub fn voice_handler(&self) -> Option<&crate::voice::bridge::VoiceHandler> {
        self.voice_handler.as_ref()
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    pub fn gate(&self) -> &Gate {
        &self.gate
    }

    /// The address a client dials: the helper's EndpointId and its home relay, no direct address.
    pub fn dial_addr(&self) -> EndpointAddr {
        let addr = self.endpoint().addr();
        let mut out = EndpointAddr::new(addr.id);
        if let Some(url) = addr.relay_urls().next() {
            out = out.with_relay_url(url.clone());
        }
        out
    }

    /// Serve the control socket (`refresh` closes connections of keys no longer paired; `blobs-share`) until the
    /// helper stops.
    /// The socket is bound 0600 inside the 0700 reach folder; a stale socket file is replaced.
    pub fn serve_control(&self) -> std::io::Result<tokio::task::JoinHandle<()>> {
        self.serve_control_signing(false)
    }

    /// [`Helper::serve_control`], answering `wake-sign` when `wake_sign` (`[reach] wake_sign`).
    pub fn serve_control_signing(
        &self,
        wake_sign: bool,
    ) -> std::io::Result<tokio::task::JoinHandle<()>> {
        self.serve_control_with(wake_sign, None)
    }

    /// [`Helper::serve_control_signing`], answering `door-pins` and `door-rtc-port` from `doors` when a door is
    /// served.
    pub fn serve_control_with(
        &self,
        wake_sign: bool,
        doors: Option<DoorControl>,
    ) -> std::io::Result<tokio::task::JoinHandle<()>> {
        let path = self.gate.store().control_socket();
        let blobs = self.blobs.clone();
        let endpoint = self.endpoint().clone();
        let came = self.came.clone();
        crate::control::serve_control(
            &path,
            self.gate.clone(),
            endpoint,
            blobs,
            wake_sign,
            doors,
            came,
        )
    }

    /// Serve the brain link on `listener` (the loopback `helper_brain`): each local connection is carried to the
    /// paired brain over `vulpine/brain/1`, dialed with this helper's key.
    pub fn serve_brain(&self, listener: tokio::net::TcpListener) -> tokio::task::JoinHandle<()> {
        let gate = self.gate.clone();
        let endpoint = self.endpoint().clone();
        tokio::spawn(async move {
            let _ended = crate::brain::serve_brain_link(gate, endpoint, listener).await;
        })
    }

    pub async fn shutdown(self) {
        drop(self.presence);
        let _stopped = self.router.shutdown().await;
    }
}
