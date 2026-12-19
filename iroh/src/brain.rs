//! The brain's own key and
//! `vulpine/brain/1`.
//!
//! - **The brain's own store.** The brain endpoint keeps its key, and the gateway it paired with, in
//!   `<state root>/reach-brain/` ([`BRAIN_DIR`]), never in the gateway helper's `reach/`: on one host the two are two
//!   folders, so the two keys differ. The key is sealed exactly as the helper's is ([`crate::custody`]'s
//!   [`Sealer`] seam; `[reach] brain_key_custody`, `"sealed"` by default), and the brain pairs with an attested
//!   `--role brain` invitation from the gateway (a brain row needs an attestation).
//! - **The brain side** is [`BrainEndpoint`]: an endpoint with the brain's key that serves `vulpine/brain/1` only, and
//!   whose accept rule ([`BrainGate`]) admits **only** the gateway's EndpointId pinned at pairing (`gateway.json` in the
//!   brain's store), before a byte; any other key is closed with [`UNPAIRED`]. Each accepted stream is one brain
//!   session: the brain command (`[reach] brain_command`, the Pi RPC brain) is spawned for it and the stream carries
//!   its stdin and stdout byte for byte. That is the smallest frame shape the brain protocol allows: today's Pi RPC
//!   over stdio (one
//!   JSON object per line) unchanged, with no header of ours. The process's stderr is dropped (nothing but labels and
//!   counts is logged).
//! - **The gateway side** is [`serve_brain_link`]: with `[reach] helper_brain = "127.0.0.1:PORT"` the helper listens
//!   on that loopback port, and each connection to it dials the one paired, admissible `brain` row by key (iroh's TLS
//!   proves the brain is that key) and splices the connection to one `vulpine/brain/1` stream. The outgoing
//!   connection is registered in the gate's live table under the brain's key, so `revoke` (or a one-shot revoke's
//!   `refresh`) closes it at once and leaves the gateway's key and every client untouched. The gateway's Cargo graph
//!   gains no iroh: it would reach the brain through that loopback port.
//! - **Off.** The gateway's `[brain]` path (a local `pi` spawn) stays the default, `helper_brain` is unset by default,
//!   and the host's `brain serve` serves only with `[reach] enabled = true` and a `brain_command`.
//!   [`crate::brain_launch`] adds the gateway's switch: `[brain] reach_link` spawns the `brain dial` shim in place of
//!   pi, whose first line is a launch line the brain host honors only under `[reach] brain_launch = "gateway"`.
//!
//! The brain's tool calls back to the gateway ride the same stream (they are Pi RPC lines); a connection the brain
//! opens to the helper itself is admitted only for a `brain` row and only on `vulpine/brain/1` (the role gate), and the
//! helper serves no such ALPN yet.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::{
    AfterHandshakeOutcome, Connection, EndpointHooks, RecvStream, SendStream, Side, VarInt,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, SecretKey};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;

use crate::brain_launch::{decode, FirstLine, LaunchMode, MAX_LINE};
use crate::custody::{CustodyError, Sealer};
use crate::helper::{Gate, ROLE, UNPAIRED};
use crate::pairing::{Store, StoreError};
use crate::roles::BRAIN_ALPN;
use crate::settings::KeyCustody;
use crate::{open_error, EndpointPlan, OpenError};

/// The brain's own reach folder under the state root (never the helper's `reach/`).
pub const BRAIN_DIR: &str = "reach-brain";

/// How long the helper waits for the brain's handshake before it drops the local connection.
pub const BRAIN_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a brain process gets to exit on its own after its stream ends (pi exits at stdin's EOF), before the kill.
pub const BRAIN_EXIT_GRACE: Duration = Duration::from_secs(2);

/// Open (creating, 0700) the brain's own store, `<state_root>/reach-brain/`.
pub fn brain_store(state_root: &Path) -> Result<Store, StoreError> {
    Store::open_dir(state_root.join(BRAIN_DIR))
}

/// The brain's key under `custody`: unsealed with `sealer` (the default; no plain fallback), or the plain file (the
/// explicit rollback).
pub fn brain_key(
    store: &Store,
    custody: KeyCustody,
    sealer: &dyn Sealer,
) -> Result<SecretKey, CustodyError> {
    match custody {
        KeyCustody::Sealed => store.unseal(sealer),
        KeyCustody::File => store.file_custody_key("brain_key_custody"),
    }
}

/// The brain process one session runs: an absolute program and its fixed arguments (`[reach] brain_command`,
/// `brain_args`). The gateway's per-launch arguments do not cross the link; the brain host fixes its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrainCommand {
    pub program: PathBuf,
    pub args: Vec<String>,
    /// `[reach] brain_launch`: what the gateway's launch line may do (fixed: nothing).
    pub launch: LaunchMode,
}

/// The brain's accept rule: only its pinned gateway, only on `vulpine/brain/1`, before a byte.
#[derive(Debug, Clone)]
pub struct BrainGate {
    gateway: EndpointId,
}

impl BrainGate {
    pub fn new(gateway: EndpointId) -> Self {
        Self { gateway }
    }

    fn admit(&self, conn: &Connection) -> AfterHandshakeOutcome {
        if conn.side() != Side::Server {
            return AfterHandshakeOutcome::Accept;
        }
        if conn.alpn() != BRAIN_ALPN {
            return AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(ROLE),
                reason: b"role".to_vec(),
            };
        }
        if conn.remote_id() != self.gateway {
            return AfterHandshakeOutcome::Reject {
                error_code: VarInt::from_u32(UNPAIRED),
                reason: b"unpaired".to_vec(),
            };
        }
        AfterHandshakeOutcome::Accept
    }
}

impl EndpointHooks for BrainGate {
    async fn after_handshake(&self, conn: &Connection) -> AfterHandshakeOutcome {
        self.admit(conn)
    }
}

/// The brain side of `vulpine/brain/1`: one brain process per accepted stream.
#[derive(Debug, Clone)]
struct BrainSessions {
    command: Arc<BrainCommand>,
    started: Arc<AtomicUsize>,
}

impl ProtocolHandler for BrainSessions {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // Every stream starts a process, so one connection has this many at once and the next
        // stream waits for one to end.
        let serving = Arc::new(tokio::sync::Semaphore::new(crate::limits::BRAIN_STREAMS));
        loop {
            let slot = tokio::select! {
                slot = Arc::clone(&serving).acquire_owned() => slot,
                _ = connection.closed() => break,
            };
            let (Ok(slot), Ok((send, recv))) = (slot, connection.accept_bi().await) else {
                break;
            };
            let command = Arc::clone(&self.command);
            let started = Arc::clone(&self.started);
            tokio::spawn(async move {
                let _slot = slot;
                // A session that fails ends alone; the connection's other sessions go on.
                let _ended = run_session(&command, &started, send, recv).await;
            });
        }
        Ok(())
    }
}

fn refuse_session(send: &mut SendStream, recv: &mut RecvStream) {
    let code = VarInt::from_u32(crate::REFUSED);
    let _reset = send.reset(code);
    let _stopped = recv.stop(code);
}

/// Read the stream's first line and spawn the brain for it: a launch line from the shim is honored
/// under `LaunchMode::Gateway` and dropped under `Fixed`; any other first line is the brain's first input.
async fn run_session(
    command: &BrainCommand,
    started: &AtomicUsize,
    mut send: SendStream,
    recv: RecvStream,
) -> std::io::Result<()> {
    let mut recv = BufReader::new(recv);
    let mut first = Vec::new();
    if let Err(err) = (&mut recv)
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', &mut first)
        .await
    {
        refuse_session(&mut send, recv.get_mut());
        return Err(err);
    }
    let mut spawn = Command::new(&command.program);
    spawn.args(&command.args);
    let carry_first = match decode(&first) {
        Err(word) => {
            refuse_session(&mut send, recv.get_mut());
            return Err(std::io::Error::other(format!("launch line: {word}")));
        }
        Ok(FirstLine::Input) => true,
        Ok(FirstLine::Launch(launch)) => {
            if command.launch == LaunchMode::Gateway {
                spawn.args(&launch.args);
                if let Some(cwd) = &launch.cwd {
                    spawn.current_dir(cwd);
                }
                spawn.envs(launch.env.iter().map(|(name, value)| (name, value)));
            }
            false
        }
    };
    let mut child = match spawn
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            refuse_session(&mut send, recv.get_mut());
            return Err(err);
        }
    };
    started.fetch_add(1, Ordering::SeqCst);
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| std::io::Error::other("brain stdin"))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("brain stdout"))?;
    let up = async {
        // The gateway's lines in; the end of the stream (or the connection closing) closes stdin, which pi reads as
        // its shutdown. A first line that was not a launch line goes first.
        if carry_first && stdin.write_all(&first).await.is_err() {
            return;
        }
        let _copied = tokio::io::copy(&mut recv, &mut stdin).await;
        let _closed = stdin.shutdown().await;
        drop(stdin);
    };
    let down = async {
        let _copied = tokio::io::copy(&mut stdout, &mut send).await;
        let _finished = send.finish();
    };
    tokio::join!(up, down);
    if tokio::time::timeout(BRAIN_EXIT_GRACE, child.wait())
        .await
        .is_err()
    {
        let _killed = child.kill().await;
    }
    Ok(())
}

/// The running brain endpoint: the brain's key, its gateway pinned, `vulpine/brain/1` served.
pub struct BrainEndpoint {
    router: Router,
    started: Arc<AtomicUsize>,
}

impl BrainEndpoint {
    /// Bind with the brain's `key`, admit only `gateway`, and run `command` once per accepted session.
    pub async fn spawn(
        key: SecretKey,
        gateway: EndpointId,
        plan: EndpointPlan,
        command: BrainCommand,
    ) -> Result<Self, OpenError> {
        let builder = crate::builder(plan)
            .secret_key(key)
            .hooks(BrainGate::new(gateway));
        let endpoint = crate::bind_gate::bind(builder)
            .await
            .map_err(|err| open_error("bind", err))?;
        let started = Arc::new(AtomicUsize::new(0));
        let sessions = BrainSessions {
            command: Arc::new(command),
            started: Arc::clone(&started),
        };
        // The router sets the endpoint's ALPNs to vulpine/brain/1 alone; any other is refused at the handshake.
        let router = Router::builder(endpoint)
            .accept(BRAIN_ALPN, sessions)
            .spawn();
        Ok(Self { router, started })
    }

    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    /// How many brain sessions (processes) were started since the endpoint was bound.
    pub fn sessions(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    pub async fn shutdown(self) {
        let _stopped = self.router.shutdown().await;
    }
}

/// Why the helper did not carry a local connection to the brain (never a key or an address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkRefusal {
    /// No admissible `brain` row is paired (none, revoked, or one needing an attestation it lacks).
    NoBrain,
    /// More than one admissible `brain` row: the helper will not pick one.
    ManyBrains,
    /// The brain did not answer, or closed the connection (it pins another gateway).
    Dial,
}

impl LinkRefusal {
    pub fn word(self) -> &'static str {
        match self {
            LinkRefusal::NoBrain => "no brain is paired",
            LinkRefusal::ManyBrains => "more than one brain is paired; revoke one",
            LinkRefusal::Dial => "the brain did not answer",
        }
    }
}

/// The gateway side: accept local connections on `listener` (the loopback `helper_brain`) and carry each to the
/// paired brain over `vulpine/brain/1`, dialed from `endpoint` (the helper's, so the brain sees the gateway's key).
/// Runs until the listener fails.
pub async fn serve_brain_link(
    gate: Gate,
    endpoint: Endpoint,
    listener: TcpListener,
) -> std::io::Result<()> {
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let gate = gate.clone();
        let endpoint = endpoint.clone();
        tokio::spawn(async move {
            if let Err(refusal) = carry(&gate, &endpoint, tcp).await {
                eprintln!("vulpine-reach: brain link: {}", refusal.word());
            }
        });
    }
}

/// The loopback address `helper_brain` binds; loopback only, so the brain link never opens to the LAN.
pub fn link_addr(addr: SocketAddr) -> Result<SocketAddr, String> {
    if addr.ip().is_loopback() {
        Ok(addr)
    } else {
        Err(format!(
            "[reach] helper_brain: the brain link listens on loopback only, not {addr}"
        ))
    }
}

async fn carry(
    gate: &Gate,
    endpoint: &Endpoint,
    tcp: tokio::net::TcpStream,
) -> Result<(), LinkRefusal> {
    let brain = gate.brain_target()?;
    let mut addr = EndpointAddr::new(brain);
    if let Some(url) = endpoint.addr().relay_urls().next() {
        addr = addr.with_relay_url(url.clone());
    }
    let conn = tokio::time::timeout(BRAIN_DIAL_TIMEOUT, endpoint.connect(addr, BRAIN_ALPN))
        .await
        .map_err(|_| LinkRefusal::Dial)?
        .map_err(|_| LinkRefusal::Dial)?;
    // Registered under the same lock revoke closes under: a brain revoked during the dial is closed here.
    if !gate.register_outbound(brain, &conn) {
        conn.close(VarInt::from_u32(crate::helper::REVOKED), b"revoked");
        return Err(LinkRefusal::NoBrain);
    }
    let (send, recv) = conn.open_bi().await.map_err(|_| LinkRefusal::Dial)?;
    let _nodelay = tcp.set_nodelay(true);
    // A revoke closes the connection under the splice, which then ends and drops the local connection.
    let _carried = crate::splice(send, recv, tcp).await;
    conn.close(VarInt::from_u32(0), b"");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_brain_store_is_not_the_helpers() {
        let root = PathBuf::from(".t").join(format!("brain-unit-{}", std::process::id()));
        let _gone = std::fs::remove_dir_all(&root);
        let helper = Store::open(&root).unwrap();
        let brain = brain_store(&root).unwrap();
        assert_ne!(helper.dir(), brain.dir());
        assert!(brain.dir().ends_with(BRAIN_DIR));
        let helper_key = helper.secret_key().unwrap();
        let brain_key = brain.secret_key().unwrap();
        assert_ne!(helper_key.public(), brain_key.public());
        let _gone = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_link_listens_on_loopback_only() {
        assert!(link_addr("127.0.0.1:8790".parse().unwrap()).is_ok());
        assert!(link_addr("[::1]:8790".parse().unwrap()).is_ok());
        assert!(link_addr("0.0.0.0:8790".parse().unwrap()).is_err());
    }
}
