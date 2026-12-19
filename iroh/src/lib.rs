//! An iroh `Route`, proved on one machine.
//!
//! The client half is [`IrohRoute`]: it dials the gateway's iroh endpoint by key (an [`EndpointAddr`] carrying only the
//! gateway's `EndpointId` and its home relay, the shape a pairing record carries) and opens one QUIC bidirectional
//! stream per pipe, on the ALPN of the protocol the pipe carries ([`Proto`]). It mirrors the gateway relay's route
//! contract
//! (`kind`, `open(proto)`, `path`) without linking that crate: the relay's
//! `Route` is blocking and its `RouteKind` is a closed enum in a crate the gateway links, so an `iroh` kind there would
//! put iroh in the gateway's Cargo graph, which the design forbids. This crate is a library of its own
//! that the gateway never links.
//!
//! The gateway half is [`Bridge`]: an iroh `ProtocolHandler` that splices every accepted stream to a loopback TCP
//! endpoint, byte for byte. On `vulpine/ws/1` the bytes are the WebSocket's HTTP upgrade and then its frames, so the
//! gateway's ws port answers the upgrade itself; on `vulpine/quic/1` the stream opens with a header naming one service
//! from a closed table (never a raw port), and an unknown name is refused before a byte reaches anything.
//!
//! [`pairing`] holds the helper's key, invitations and paired list as owner-only files, and
//! [`helper`] (the accept rule that closes an unpaired key before a byte, `vulpine/pair/1`, revocation that closes live
//! connections, the client's `pair` call); a host program (for example vulpine-reach) drives them.
//!
//! [`Proto::Tcp`] is `vulpine/tcp/1`: one stream per TCP connection to a service in the
//! helper's loopback allow-list, `ssh` first, named first exactly like `vulpine/quic/1`; [`forward`] is the client's
//! `forward` listener and its stdin/stdout `proxy`, usable as ssh's ProxyCommand.
//!
//! [`roles`]: every paired row has a role and
//! grants, the accept rule checks the key and the connection's ALPN together before a byte, and a [`Bridge`] built
//! [`Bridge::with_check`] checks the stream header's service against the remote key's row before it dials.
//!
//! [`custody`] (the helper's key sealed at
//! rest under a YubiKey HMAC slot, `seal` always rotating, `serve` refusing with exit 78 rather than falling back to a
//! plain file) and [`attest`] (a hardware attestation of the new key at pairing, required for the brain and
//! agent-signer roles and any tcp grant; rows paired before custody read `pre-custody`).
//!
//! [`brain`]: the brain's own key in its own store (`reach-brain/`, sealed
//! like the helper's), the brain endpoint serving `vulpine/brain/1` to its pinned gateway alone, and the helper's
//! loopback brain link that dials the paired brain by key (`[reach] helper_brain`, off by default).
//!
//! [`delegate`]: agent keys, a throwaway iroh key for one
//! connection vouched for by a paired `agent-signer` key in a signed record presented on `vulpine/delegate/1`;
//! admitted once, never replayed, voided with its signer (`[reach] delegations`, off by default).
//!
//! [`presence`]: one iroh-gossip topic per home on `vulpine/presence/1`, a signed beat per
//! paired machine every 15 s (label, role, route, RTT, sent_at), the helper keeping the newest beat per label behind
//! the same accept rule, and the host's `presence` reading who is online (`[reach] presence`, off by default).
//!
//! [`local`]: the same-host path. A local client reaches the helper through the same
//! protocol over a Unix datagram socket (iroh's custom-transport path): the same QUIC and TLS, ALPNs, frames, accept
//! rule and pairing, with no relay and no network (`[reach] same_host`, off by default).
//!
//! [`voice`]: `vulpine/voice/1`, a versioned
//! control stream and media frames as QUIC datagrams with a 12-byte header and an epoch fence, `client` rows that grant
//! `voice` only, never delegated (`[reach] voice`, off by default), with the Opus codec and the gateway bridge.
//!
//! [`mcp`]: `vulpine/mcp/1`, one agent session per
//! stream (a hello and an accept, then one MCP JSON-RPC message per frame) opened only by a delegated key, carried to a
//! per-session `[reach] helper_mcp_command` child on the gateway host, and the host `mcp` shim; [`framing`] is the
//! one length-prefixed framer it shares with `vulpine/voice/1` (`[reach] mcp`, off by default).
//!
//! [`info_plist`]: reading the Info.plist build.rs links into the host program on macOS (the
//! `NSLocalNetworkUsageDescription` a launchd agent needs for macOS's Local Network alert), for `lan-probe` and a test.
//!
//! [`path_log`]: `--path-log`, a redacted, timestamped log of iroh's own path and hole-punching
//! events, to find why the direct LAN path never forms (the binary's `lan-echo` tests plain UDP beside it).
//!
//! [`pq`]: the hybrid X25519MLKEM768 key exchange iroh 1.7 offers first, and `[reach] pq`
//! (`prefer`, the default, or `require`, which refuses a classical handshake), applied at every bind.
//!
//! Not here (later work): the operator's own relay server, the status file's `reach` field and
//! `reach_path` rows, connection reuse across pipes.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use iroh::endpoint::{presets, Connection, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::tls::CaTlsConfig;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMap, RelayMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub mod acp;
pub mod allowlist;
pub mod allowlist_sync;
pub mod answering;
pub mod attest;
mod bind_gate;
pub mod blobs;
pub mod brain;
pub mod brain_launch;
pub mod came;
pub mod client;
pub mod conn_note;
mod control;
pub mod custody;
pub mod custody_piv;
pub mod custody_se;
pub mod delegate;
pub mod direct;
pub mod discover;
pub mod forward;
pub mod framing;
mod gate;
pub mod helper;
pub mod helper_log;
mod helper_pair;
pub mod hold;
pub mod hop;
pub mod local;
pub mod mcp;
pub mod mcp_lease;
pub mod mcp_shim;
pub mod names;
pub mod pairing;
pub mod path_log;
pub mod pq;
pub mod presence;
pub mod relay_access;
pub mod relay_pick;
pub mod session;
pub mod settings;
pub mod settings_overlay;
mod settings_words;
pub mod shared;
pub mod voice;

/// The word `[reach] routes` would name this route by (the route registry's `RouteKind::Iroh`).
pub const ROUTE_KIND: &str = reach_core::path::route::IROH;

/// The longest service name a `vulpine/quic/1` header may carry (one length byte, then the name).
pub use reach_core::MAX_SERVICE_NAME;

/// The application error code a refused stream is reset or stopped with.
pub use reach_core::close::REFUSED;

/// What one pipe carries: one ALPN per protocol. Pairing (`vulpine/pair/1`) lives in [`helper`]; ACP
/// (`vulpine/acp/1`) joins when it is added. The contract crate's, re-exported.
pub use reach_core::Proto;

/// Roles and grants: the contract crate's, re-exported so `reach_iroh::roles` stays the path.
pub use reach_core::roles;
pub use reach_core::service;

/// Which path a pipe's connection is on (the route report's `via` and `rtt_ms`): the contract crate's, re-exported.
/// `via` is `relay`, `direct` or `local`; None before a connection has a selected path.
pub use reach_core::PathReport;

/// The selected path of `conn` as a [`PathReport`] (iroh's `Connection::paths`, `Path::is_relay`, `Path::rtt`).
pub fn path_report(conn: &Connection) -> PathReport {
    let paths = conn.paths();
    let selected = paths.iter().find(|path| path.is_selected());
    match selected {
        Some(path) => PathReport {
            via: Some(if path.is_relay() {
                "relay"
            } else if local::is_local(path.remote_addr()) {
                local::VIA
            } else if hop::is_hop(path.remote_addr()) {
                hop::VIA
            } else {
                "direct"
            }),
            rtt_ms: Some(u64::try_from(path.rtt().as_millis()).unwrap_or(u64::MAX)),
            punch_ms: None,
        },
        None => PathReport::default(),
    }
}

/// True when every open path of `conn` goes through a relay (no direct path was punched).
pub fn relay_only(conn: &Connection) -> bool {
    let paths = conn.paths();
    !paths.is_empty() && paths.iter().all(|path| path.is_relay())
}

/// Why a route could not open a pipe. The detail is iroh's own words; it never carries a key. The contract crate's,
/// re-exported; this crate's errors name the `iroh` route.
pub use reach_core::OpenError;

pub(crate) fn open_error(stage: &str, err: impl fmt::Display) -> OpenError {
    OpenError::new(ROUTE_KIND, format!("{stage}: {err}"))
}

/// One open pipe: a QUIC bidirectional stream and the connection it rides (kept so the stream outlives no connection
/// and the caller can read its path).
pub struct Pipe {
    pub send: SendStream,
    pub recv: RecvStream,
    pub conn: Connection,
}

/// How an endpoint is bound for reach: which relays it may use, how it trusts their certificates, and whether direct
/// paths are allowed at all.
#[derive(Clone)]
pub struct EndpointPlan {
    /// The relays this endpoint homes on: ours, never n0's unless a config says so.
    pub relays: RelayMap,
    /// How the relays' TLS certificates are checked.
    pub ca: CaTlsConfig,
    /// No IP transport: every byte goes through the relay. The tests simulate NAT this way.
    pub relay_only: bool,
    /// The ALPNs this endpoint accepts (empty for a dial-only client).
    pub alpns: Vec<Vec<u8>>,
}

/// Bind an endpoint for reach: no address-lookup service (pairing carries the relay URL), only the relays in
/// `plan` (none at all when it lists none: a same-host-only helper), and no IP transport when `plan.relay_only`.
pub async fn bind(plan: EndpointPlan) -> Result<Endpoint, OpenError> {
    bind_gate::bind(builder(plan))
        .await
        .map_err(|err| open_error("bind", err))
}

/// [`bind`] with this endpoint's long-lived secret key (a client's relay or the helper: one key per machine).
pub async fn bind_with_key(
    plan: EndpointPlan,
    key: iroh::SecretKey,
) -> Result<Endpoint, OpenError> {
    bind_gate::bind(builder(plan).secret_key(key))
        .await
        .map_err(|err| open_error("bind", err))
}

/// Bind an endpoint with `key` whose only transport is `carrier` (a carrier under iroh): no IP
/// transport, no relay and no address lookup, so it reaches, and is reached at, that carrier's addresses alone.
/// [`local::bind_local_client`] is this for the same-host socket; the fault carrier of the tests is another.
pub async fn bind_on_carrier(
    key: iroh::SecretKey,
    carrier: std::sync::Arc<dyn iroh::endpoint::transports::CustomTransport>,
) -> Result<Endpoint, OpenError> {
    let builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .clear_ip_transports()
        .clear_relay_transports()
        .add_custom_transport(carrier);
    bind_gate::bind(builder)
        .await
        .map_err(|err| open_error("bind", err))
}

/// The endpoint builder [`bind`] uses, for callers that add a key or hooks (the helper). Bind it through
/// `bind_gate::bind`, never `.bind()` directly.
pub(crate) fn builder(plan: EndpointPlan) -> iroh::endpoint::Builder {
    let no_relay = plan.relays.is_empty();
    let builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Custom(plan.relays))
        .ca_tls_config(plan.ca)
        .alpns(plan.alpns);
    let builder = if no_relay {
        builder.clear_relay_transports()
    } else {
        builder
    };
    if plan.relay_only {
        builder.clear_ip_transports()
    } else if LOOPBACK_ONLY {
        // One IPv4 loopback transport, never iroh's default `[::]` and `0.0.0.0` pair.
        builder
            .clear_ip_transports()
            .bind_addr(std::net::SocketAddr::from((
                std::net::Ipv4Addr::LOCALHOST,
                0,
            )))
            .expect("the loopback address is a valid bind address")
    } else {
        builder
    }
}

/// On in cargo test builds only (the `loopback-only` feature, turned on through a dev-dependency in this
/// crate and its clients' tests), so a test binary never listens on a wildcard address. macOS's Application
/// Firewall asks about, and records, every unsigned binary that does, and a test binary's path changes every build.
/// A product build leaves the feature off and binds as before. A lint in the consuming product's repository can keep both halves.
pub const LOOPBACK_ONLY: bool = cfg!(feature = "loopback-only");

/// The loopback interface's link-local address (`fe80::1`, with that interface's scope) on `port`, found by
/// binding it: None on a machine whose loopback has none. macOS gives `lo0` one; a test build's helper holds it
/// beside `127.0.0.1` and `::1`.
pub(crate) fn loopback_link_local(port: u16) -> Option<std::net::SocketAddrV6> {
    let ip = std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    (1..=32u32)
        .find(|scope| {
            std::net::UdpSocket::bind(std::net::SocketAddrV6::new(ip, 0, 0, *scope)).is_ok()
        })
        .map(|scope| std::net::SocketAddrV6::new(ip, port, 0, scope))
}

/// The client side of reach over iroh: dial the gateway by key, one stream per pipe.
pub struct IrohRoute {
    pub(crate) endpoint: Endpoint,
    pub(crate) gateway: EndpointAddr,
    pub(crate) last: Mutex<Option<Connection>>,
}

impl IrohRoute {
    /// `gateway` is what a pairing record carries: the gateway's `EndpointId` and its home relay URL.
    pub fn new(endpoint: Endpoint, gateway: EndpointAddr) -> Self {
        Self {
            endpoint,
            gateway,
            last: Mutex::new(None),
        }
    }

    pub fn kind(&self) -> &'static str {
        ROUTE_KIND
    }

    /// Open one pipe for `proto`. A `Proto::Quic` pipe needs a service header: use [`IrohRoute::open_service`].
    pub async fn open(&self, proto: Proto) -> Result<Pipe, OpenError> {
        let conn = self
            .endpoint
            .connect(self.gateway.clone(), proto.alpn())
            .await
            .map_err(|err| open_error("connect", err))?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|err| open_error("open stream", err))?;
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(conn.clone());
        Ok(Pipe { send, recv, conn })
    }

    /// Open one `vulpine/quic/1` stream to the gateway's service `service` (a name from the gateway's closed table).
    /// The header goes out at once; the gateway refuses an unknown name by resetting the stream.
    pub async fn open_service(&self, service: &str) -> Result<Pipe, OpenError> {
        self.open_named(Proto::Quic, service).await
    }

    /// Open one stream on `proto` (`Quic` or `Tcp`) whose first bytes name `service`. The header goes out at once;
    /// the gateway refuses a name outside its table by resetting the stream before it dials anything.
    pub async fn open_named(&self, proto: Proto, service: &str) -> Result<Pipe, OpenError> {
        let header = service_header(service)?;
        let mut pipe = self.open(proto).await?;
        pipe.send
            .write_all(&header)
            .await
            .map_err(|err| open_error("service header", err))?;
        Ok(pipe)
    }

    /// Open one `vulpine/acp/1` bidirectional stream to the gateway.
    pub async fn open_acp(&self) -> Result<Pipe, OpenError> {
        let conn = self
            .endpoint
            .connect(self.gateway.clone(), crate::roles::ACP_ALPN)
            .await
            .map_err(|err| open_error("connect", err))?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|err| open_error("open stream", err))?;
        *self.last.lock().unwrap_or_else(PoisonError::into_inner) = Some(conn.clone());
        Ok(Pipe { send, recv, conn })
    }

    /// The path the last opened pipe's connection is on.
    pub fn path(&self) -> PathReport {
        let last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        last.as_ref().map(path_report).unwrap_or_default()
    }
}

/// A `vulpine/quic/1` header: one length byte, then the service name (ASCII letters, digits, `-` and `_`).
/// [`reach_core::service_header`], with its refusal as this route's [`OpenError`].
pub fn service_header(service: &str) -> Result<Vec<u8>, OpenError> {
    reach_core::service_header(service).map_err(|err| OpenError::new(ROUTE_KIND, err.to_string()))
}

/// A program the helper runs once per accepted stream, the stream carrying its stdin and stdout (its stderr is
/// dropped): an absolute path and fixed arguments. The relay's iroh route uses it for `relay-bridge`, which is a stdio
/// program (ssh runs it today), so no TCP port is opened for it on the gateway host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildCommand {
    pub program: std::path::PathBuf,
    pub args: Vec<String>,
}

#[path = "bridge_limits.rs"]
pub mod limits;

/// Where a [`Bridge`] sends the streams it accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Every stream to one loopback endpoint (`vulpine/ws/1` to the ws port, `vulpine/relay/1` to `relay-bridge`).
    One(SocketAddr),
    /// Every stream to one layer-1 Unix socket (`gateway-ws.sock`).
    OneUnix(std::path::PathBuf),
    /// Every stream to its own run of a program over stdio (`vulpine/relay/1` to `relay-bridge`,
    /// `[reach] helper_relay_command`).
    Command(ChildCommand),
    /// `vulpine/quic/1` and `vulpine/tcp/1`: the stream's header names a service; only the names in this closed table
    /// are served.
    Services(BTreeMap<String, SocketAddr>),
}

/// Whether the remote key may open the named service (the row's grants), asked after the header is read and
/// before anything is dialed.
pub type ServiceCheck = Arc<dyn Fn(EndpointId, &str) -> bool + Send + Sync>;

/// The gateway side of one ALPN: splices each accepted stream to its loopback target, byte for byte.
#[derive(Clone)]
pub struct Bridge {
    target: Arc<Target>,
    check: Option<ServiceCheck>,
    /// Where each loopback socket this bridge opens is noted, with the key it carries.
    came: Option<came::Came>,
    /// The streams one key is served at once, and the two waits ([`limits`]).
    per_key: limits::PerKey,
    header_wait: std::time::Duration,
    connect_wait: std::time::Duration,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge")
            .field("target", &self.target)
            .field("checked", &self.check.is_some())
            .finish()
    }
}

impl Bridge {
    pub fn new(target: Target) -> Self {
        Self {
            target: Arc::new(target),
            check: None,
            came: None,
            per_key: limits::PerKey::new(limits::SERVICE_STREAMS),
            header_wait: limits::SERVICE_HEADER_WAIT,
            connect_wait: limits::TARGET_CONNECT_WAIT,
        }
    }

    /// Serve one key at most `streams` at once, over all its connections (at least
    /// one). A stream over the number waits until one ends; a connection arriving at the number is closed.
    pub fn serving(mut self, streams: usize) -> Self {
        self.per_key = limits::PerKey::new(streams);
        self
    }

    /// The waits for a stream's service name and for the connect to its target (the defaults are [`limits`]').
    pub fn waits(mut self, header: std::time::Duration, connect: std::time::Duration) -> Self {
        self.header_wait = header;
        self.connect_wait = connect;
        self
    }

    /// Note every loopback socket this bridge opens in `came`, with the admitted key.
    pub fn naming(mut self, came: came::Came) -> Self {
        self.came = Some(came);
        self
    }

    /// A [`Target::Services`] bridge that also asks `check` for the remote key and the header's name.
    pub fn with_check(target: Target, check: ServiceCheck) -> Self {
        Self {
            check: Some(check),
            ..Self::new(target)
        }
    }
}

impl ProtocolHandler for Bridge {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let remote = connection.remote_id();
        // The key's streams are counted over all its connections, and a connection that
        // arrives while the key is at its number is closed.
        let Some(serving) = self.per_key.arrive(remote) else {
            helper_log::limit(connection.alpn());
            connection.close(VarInt::from_u32(reach_core::close::LIMIT), b"limit");
            return Ok(());
        };
        loop {
            // A stream over the number waits for one to end and is not refused. It is taken first and
            // then waits, so a connection with nothing to serve holds none of its key's slots.
            let Ok((send, recv)) = connection.accept_bi().await else {
                break;
            };
            let slot = tokio::select! {
                slot = Arc::clone(&serving).acquire_owned() => slot,
                _ = connection.closed() => break,
            };
            let Ok(slot) = slot else {
                break;
            };
            let target = Arc::clone(&self.target);
            let check = self.check.clone();
            let whose = self
                .came
                .clone()
                .map(|came| (came, attest::peer_id(remote)));
            let waits = (self.header_wait, self.connect_wait);
            tokio::spawn(async move {
                let _slot = slot;
                // A stream that fails ends alone; the connection and its other streams go on.
                let allowed = |name: &str| check.as_ref().is_none_or(|check| check(remote, name));
                let _ended = serve_stream(&target, &allowed, whose, waits, send, recv).await;
            });
        }
        Ok(())
    }
}

async fn serve_stream(
    target: &Target,
    allowed: &(dyn Fn(&str) -> bool + Sync),
    whose: Option<(came::Came, reach_core::PeerId)>,
    (header_wait, connect_wait): (std::time::Duration, std::time::Duration),
    mut send: SendStream,
    mut recv: RecvStream,
) -> std::io::Result<()> {
    let addr = match target {
        Target::One(addr) => *addr,
        Target::OneUnix(path) => {
            let unix =
                match tokio::time::timeout(connect_wait, tokio::net::UnixStream::connect(path))
                    .await
                {
                    Ok(Ok(unix)) => unix,
                    Ok(Err(err)) => {
                        refuse(&mut send, &mut recv);
                        return Err(err);
                    }
                    Err(_) => {
                        refuse(&mut send, &mut recv);
                        return Err(std::io::ErrorKind::TimedOut.into());
                    }
                };
            return splice(send, recv, unix).await;
        }
        Target::Command(command) => return splice_child(command, send, recv).await,
        Target::Services(table) => {
            // A stream that does not name its service in time is refused as one that names none.
            let named = tokio::time::timeout(header_wait, read_service(&mut recv)).await;
            match named.ok().flatten() {
                Some(name) if table.contains_key(&name) && allowed(&name) => table[&name],
                _ => {
                    refuse(&mut send, &mut recv);
                    return Ok(());
                }
            }
        }
    };
    // The connect to the target has its own wait: a target that does not answer refuses the stream.
    let tcp = match tokio::time::timeout(connect_wait, TcpStream::connect(addr)).await {
        Ok(Ok(tcp)) => tcp,
        Ok(Err(err)) => {
            refuse(&mut send, &mut recv);
            return Err(err);
        }
        Err(_) => {
            refuse(&mut send, &mut recv);
            return Err(std::io::ErrorKind::TimedOut.into());
        }
    };
    tcp.set_nodelay(true)?;
    // Noted before a byte is written, and until the splice ends.
    let _named = whose.and_then(|(came, peer)| came.name(&tcp, peer));
    splice(send, recv, tcp).await
}

/// How many bytes of name follow a service header's length byte; None for a length no header has (`0`, or over
/// [`MAX_SERVICE_NAME`]), so nothing more is read for it.
pub fn service_name_len(len: u8) -> Option<usize> {
    let len = usize::from(len);
    (1..=MAX_SERVICE_NAME).contains(&len).then_some(len)
}

/// The service a whole `quic` or `tcp` stream header names: the length byte, that many bytes of name, and nothing
/// after. None for anything else. It is the one decoder of a peer's bytes the two service riders have, kept a
/// function of bytes so the fuzz target `reach_services` runs the code the porter runs ([`service_header`] writes
/// what this reads).
pub fn service_of(header: &[u8]) -> Option<&str> {
    reach_core::service::decode_header(header).ok()
}

async fn read_service(recv: &mut RecvStream) -> Option<String> {
    let first = recv.read_u8().await.ok()?;
    let len = service_name_len(first)?;
    let mut header = vec![first; len + 1];
    recv.read_exact(&mut header[1..]).await.ok()?;
    service_of(&header).map(str::to_owned)
}

fn refuse(send: &mut SendStream, recv: &mut RecvStream) {
    let code = VarInt::from_u32(REFUSED);
    // Either side may already be closed by the peer; refusing twice is harmless.
    let _sent = send.reset(code);
    let _stopped = recv.stop(code);
}

/// Copy both directions until each side ends; a FIN on one side finishes the other side's write half.
/// Run `command` for one stream and carry its stdin and stdout until both ends are done; a program that cannot start
/// refuses the stream.
async fn splice_child(
    command: &ChildCommand,
    mut send: SendStream,
    mut recv: RecvStream,
) -> std::io::Result<()> {
    let spawned = tokio::process::Command::new(&command.program)
        .args(&command.args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(err) => {
            refuse(&mut send, &mut recv);
            return Err(err);
        }
    };
    let (Some(mut stdin), Some(mut stdout)) = (child.stdin.take(), child.stdout.take()) else {
        refuse(&mut send, &mut recv);
        return Err(std::io::Error::other("the command has no pipes"));
    };
    let up = async {
        let _copied = tokio::io::copy(&mut recv, &mut stdin).await;
        let _closed = stdin.shutdown().await;
        drop(stdin);
    };
    let down = async {
        let _copied = tokio::io::copy(&mut stdout, &mut send).await;
        let _finished = send.finish();
    };
    tokio::join!(up, down);
    if tokio::time::timeout(std::time::Duration::from_secs(2), child.wait())
        .await
        .is_err()
    {
        let _killed = child.kill().await;
    }
    Ok(())
}

pub(crate) async fn splice<S>(
    mut send: SendStream,
    mut recv: RecvStream,
    io: S,
) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut io_read, mut io_write) = tokio::io::split(io);
    let up = async {
        tokio::io::copy(&mut recv, &mut io_write).await?;
        io_write.shutdown().await
    };
    let down = async {
        tokio::io::copy(&mut io_read, &mut send).await?;
        send.shutdown().await
    };
    tokio::try_join!(up, down).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpns_are_the_addendums() {
        let alpns: Vec<&[u8]> = Proto::ALL.iter().map(|p| p.alpn()).collect();
        assert_eq!(
            alpns,
            vec![
                b"vulpine/ws/1".as_slice(),
                b"vulpine/relay/1".as_slice(),
                b"vulpine/quic/1".as_slice(),
                b"vulpine/tcp/1".as_slice()
            ]
        );
    }

    #[test]
    fn a_header_names_its_service_or_nothing() {
        assert_eq!(service_of(b"\x04echo"), Some("echo"));
        let longest = "x".repeat(MAX_SERVICE_NAME);
        assert_eq!(
            service_of(&service_header(&longest).unwrap()),
            Some(longest.as_str())
        );
        for bad in [
            b"".as_slice(),
            b"\x00",
            b"\x04ech",
            b"\x04echo!",
            b"\x03a b",
            b"\x04..\\x",
            b"\x02\xc3\xa9",
            b"\x02\xff\xfe",
        ] {
            assert_eq!(service_of(bad), None, "{bad:?}");
        }
        // The length byte alone says how much the porter reads, and whether it reads at all.
        assert_eq!(service_name_len(0), None);
        assert_eq!(service_name_len(1), Some(1));
        assert_eq!(service_name_len(64), Some(MAX_SERVICE_NAME));
        assert_eq!(service_name_len(65), None);
        assert_eq!(service_name_len(255), None);
    }

    #[test]
    fn service_header_is_length_then_name() {
        assert_eq!(service_header("echo").unwrap(), b"\x04echo".to_vec());
        assert!(service_header("").is_err());
        assert!(service_header("a b").is_err());
        assert!(service_header("../x").is_err());
        assert!(service_header(&"x".repeat(MAX_SERVICE_NAME + 1)).is_err());
        assert_eq!(
            service_header(&"x".repeat(MAX_SERVICE_NAME)).unwrap().len(),
            65
        );
    }
}
