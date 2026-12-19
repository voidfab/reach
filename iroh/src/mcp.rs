//! `vulpine/mcp/1`, agent
//! sessions over reach. One bidirectional stream per agent session carries a hello and an accept, then one MCP JSON-RPC
//! message per frame, both ways, byte for byte. MCP ends on the gateway host: the helper runs one
//! `[reach] helper_mcp_command` child per session over stdio, and the shim on the agent's machine is a pipe.
//!
//! - **Who may open it**: only a key holding a one-shot delegated admission for `vulpine/mcp/1`, signed by an
//!   `agent-signer` row whose `may_delegate` names `mcp`, with the session's kind word as the delegation's service. A
//!   paired key, whatever its row, is closed with `ROLE` before a byte ([`crate::helper::Gate`]); no row may carry the
//!   grant ([`crate::roles`]). A `cloud-agent` row is planned.
//! - **The hello and the accept** are always `len32` frames ([`crate::framing`]): the shim's [`Hello`]
//!   (`{"v":1,"kind":..,"label":..,"project":..,"resume":null,"framing":["len32","ndjson"]}`), then the helper's
//!   [`Accept`] (`{"v":1,"lease_ok":true,"resume":null,"max_frame":65536,"framing":"len32"}`) or `{"v":1,"refuse":
//!   "<word>"}` with one of [`REFUSALS`]. A bad hello is answered with its refusal and spawns nothing.
//! - **Framing after the accept**: `len32`, the voice control stream's length prefixes, is ours and the default. The
//!   MCP specification (revision 2026-07-28, "Transports", section "Custom Transports") says a custom transport over a
//!   reliable bidirectional byte stream SHOULD reuse the stdio framing (newline-delimited JSON-RPC, no embedded
//!   newline, "stdio" page), so `ndjson` is offered beside it: the shim lists what it speaks in preference order and
//!   the helper takes the first it knows. Both readers check the size before allocating past the cap.
//! - **Limits**: a frame over `max_frame` (64 KiB by default, 256 KiB at most) closes the connection with
//!   [`LIMIT`] and kills the child; live sessions per signer row (6, at most 16) and on the helper (32, at most 64) are
//!   checked when the signer presents the delegation (op 3, refused `no limit`); a session with no frame either way
//!   for [`IDLE`] is closed. A frame holding a raw newline is dropped and counted (stdio's MUST), never passed on.
//! - **Leases:** the session is a lease ([`crate::mcp_lease`]): the accept hands out a single-use resume secret and the
//!   seconds until the shim should roll over (`roll_in_s`); a hello carrying the secret on a new delegated key moves
//!   the lease (the same connector child) to it. The project tag is the shim's keyed hash ([`crate::mcp_shim`]) and
//!   rides to the child as `--project`.
//! - **Not yet** (later work): per-call rate caps, `ask_nonce` and the bound ask, the `reach_mcp_session` audit
//!   row (with the connector's counts).
//!
//! Off by default: `[reach] mcp = false` serves no `vulpine/mcp/1` (the ALPN is refused at the handshake), and
//! `enabled = false` turns it off too. Nothing here logs a key, an EndpointId, a lease or a frame's bytes.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use reach_core::frame::{self as wire, FrameReader};
use reach_core::session::{SendPipe, Session};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use crate::framing::{read_line, write_line, FrameError};
use crate::helper::{Gate, REVOKED, ROLE};
use crate::mcp_lease::{roll_in, Binding, Lease, Refused, Secrets};
use crate::{open_error, ChildCommand, OpenError};

pub use crate::roles::MCP_ALPN;

/// The hello and accept version (`"v"`); a change takes `vulpine/mcp/2`.
pub const VERSION: u32 = 1;
/// The close code for a frame over `max_frame`.
pub const LIMIT: u32 = 7;
/// The close code a session ends with.
pub const DONE: u32 = 0;
/// `max_frame`'s default and its cap.
pub const DEFAULT_MAX_FRAME: usize = 64 * 1024;
pub const MAX_FRAME_CAP: usize = 256 * 1024;
/// The most bytes a hello may hold (it carries a few short words).
pub const MAX_HELLO: usize = 4096;
/// Live sessions per signer row: the default and the cap.
pub const DEFAULT_MACHINE_SESSIONS: usize = 6;
pub const MACHINE_SESSIONS_CAP: usize = 16;
/// Live sessions on the helper: the default and the cap.
pub const DEFAULT_SESSIONS: usize = 32;
pub const SESSIONS_CAP: usize = 64;
/// How long the hello may take.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// A session with no frame either way this long is closed (Claude Code's idle window for a stdio server).
pub const IDLE: Duration = Duration::from_secs(30 * 60);
/// The session kinds: a label the shim asserts, bound into the signed delegation as its service.
pub const KINDS: [&str; 6] = ["claude-code", "codex", "pi", "grok", "hermes", "other"];
/// What `--kind` takes.
pub const KIND_USE: &str = "--kind is one of claude-code, codex, pi, grok, hermes, other";
/// The longest session label.
pub const MAX_SESSION_LABEL: usize = 16;
/// The longest subject after `agent/` (the gateway's `frontier_subject_ok`).
pub const MAX_SUBJECT: usize = 32;
/// The helper's refusal words.
pub const REFUSALS: [&str; 7] = [
    "version", "hello", "grant", "kind", "limit", "resume", "gateway",
];

/// True for one of [`KINDS`].
pub fn kind_ok(kind: &str) -> bool {
    KINDS.contains(&kind)
}

/// True for a session label: a fleet label of at most [`MAX_SESSION_LABEL`] characters.
pub fn session_label_ok(label: &str) -> bool {
    label.len() <= MAX_SESSION_LABEL && crate::pairing::valid_label(label)
}

/// True for a project tag: 8 bytes as unpadded base64url (11 characters).
fn project_ok(tag: &str) -> bool {
    tag.len() == 11 && unb64url(tag).is_some_and(|raw| raw.len() == 8)
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Unpadded base64url (the project tag, the resume secret).
pub fn b64url(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(char::from(B64URL[(n >> (18 - 6 * i)) as usize & 63]));
        }
    }
    out
}

/// The bytes of unpadded base64url; None for anything else.
pub fn unb64url(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            let v = B64URL.iter().position(|b| b == c)?;
            n |= (v as u32) << (18 - 6 * i);
        }
        if (chunk.len() == 2 && n & 0xffff != 0) || (chunk.len() == 3 && n & 0xff != 0) {
            return None;
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// How frames are cut after the accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// The voice control stream's `u32 BE length` + bytes: ours, the default.
    Len32,
    /// The MCP specification's stdio framing: one JSON-RPC message per line.
    Ndjson,
}

impl Framing {
    pub const ALL: [Framing; 2] = [Framing::Len32, Framing::Ndjson];

    pub fn word(self) -> &'static str {
        match self {
            Framing::Len32 => "len32",
            Framing::Ndjson => "ndjson",
        }
    }

    pub fn from_word(word: &str) -> Option<Framing> {
        Framing::ALL.into_iter().find(|f| f.word() == word)
    }
}

/// The shim's first frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub v: u32,
    pub kind: String,
    #[serde(default)]
    pub label: Option<String>,
    /// The keyed project tag (8 bytes, base64url, [`crate::mcp_shim::project_tag`]).
    #[serde(default)]
    pub project: Option<String>,
    /// The resume secret of a rollover (the previous accept's `resume`).
    #[serde(default)]
    pub resume: Option<String>,
    /// The framings the shim speaks, preferred first; empty: `len32`.
    #[serde(default)]
    pub framing: Vec<String>,
}

impl Hello {
    /// A hello for `kind`, offering `len32` then `ndjson`.
    pub fn new(kind: &str) -> Hello {
        Hello {
            v: VERSION,
            kind: kind.to_string(),
            label: None,
            project: None,
            resume: None,
            framing: Framing::ALL.iter().map(|f| f.word().to_string()).collect(),
        }
    }
}

/// The helper's accept.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Accept {
    pub v: u32,
    pub lease_ok: bool,
    /// The single-use resume secret for the next rollover (base64url, 16 bytes).
    pub resume: Option<String>,
    pub max_frame: u32,
    pub framing: String,
    /// Seconds from this accept until the shim should roll over (five minutes before the live cap).
    #[serde(default)]
    pub roll_in_s: Option<u64>,
}

/// The helper's answer to a hello: an accept, or a refusal word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Accept(Accept),
    Refuse(String),
}

#[derive(Serialize, Deserialize)]
struct RefuseFrame {
    v: u32,
    refuse: String,
}

impl Answer {
    pub fn to_json(&self) -> Vec<u8> {
        let encoded = match self {
            Answer::Accept(accept) => serde_json::to_vec(accept),
            Answer::Refuse(word) => serde_json::to_vec(&RefuseFrame {
                v: VERSION,
                refuse: word.clone(),
            }),
        };
        // Plain structs of strings, numbers and booleans: serializing cannot fail.
        encoded.unwrap_or_default()
    }

    pub fn parse(bytes: &[u8]) -> Result<Answer, McpError> {
        let value: serde_json::Value =
            serde_json::from_slice(bytes).map_err(|_| McpError::Protocol("answer is not JSON"))?;
        if value.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
            return Err(McpError::Protocol("answer has an unknown version"));
        }
        if value.get("refuse").is_some() {
            let refused: RefuseFrame = serde_json::from_value(value)
                .map_err(|_| McpError::Protocol("refusal is malformed"))?;
            return Ok(Answer::Refuse(refused.refuse));
        }
        serde_json::from_value(value)
            .map(Answer::Accept)
            .map_err(|_| McpError::Protocol("accept is malformed"))
    }
}

/// Check a hello against the delegation's kind: the hello and the framing to use, or the refusal word.
pub fn check_hello(bytes: &[u8], delegated_kind: &str) -> Result<(Hello, Framing), &'static str> {
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "hello")?;
    if value.get("v").and_then(serde_json::Value::as_u64) != Some(u64::from(VERSION)) {
        return Err("version");
    }
    let hello: Hello = serde_json::from_value(value).map_err(|_| "hello")?;
    if hello.kind != delegated_kind {
        return Err("kind");
    }
    let resume_ok =
        |r: &str| unb64url(r).is_some_and(|raw| raw.len() == crate::mcp_lease::RESUME_LEN);
    if hello.label.as_deref().is_some_and(|l| !session_label_ok(l))
        || hello.project.as_deref().is_some_and(|p| !project_ok(p))
    {
        return Err("hello");
    }
    if hello.resume.as_deref().is_some_and(|r| !resume_ok(r)) {
        return Err("resume");
    }
    let framing = if hello.framing.is_empty() {
        Framing::Len32
    } else {
        hello
            .framing
            .iter()
            .find_map(|w| Framing::from_word(w))
            .ok_or("hello")?
    };
    Ok((hello, framing))
}

/// The gateway subject of a session: `agent/<machine>-<kind>`, the machine label lowercased with every other
/// character a dash; None when it does not fit [`MAX_SUBJECT`].
pub fn subject_for(machine: &str, kind: &str) -> Option<String> {
    let machine: String = machine
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let machine = machine.trim_matches('-');
    let tail = format!("{machine}-{kind}");
    (!machine.is_empty() && tail.len() <= MAX_SUBJECT).then(|| format!("agent/{tail}"))
}

/// What the helper serves on `vulpine/mcp/1` (`[reach] mcp`, `helper_mcp_command`, `helper_mcp_args`,
/// `mcp_max_frame`, `mcp_machine_sessions`, `mcp_sessions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpOptions {
    /// Serve the ALPN at all (off by default: the rollback).
    pub enabled: bool,
    /// The connector's stdio mode, run once per session; None: every hello is refused `gateway` (the rollback).
    pub command: Option<ChildCommand>,
    pub max_frame: usize,
    pub machine_sessions: usize,
    pub sessions: usize,
}

impl Default for McpOptions {
    fn default() -> Self {
        McpOptions {
            enabled: false,
            command: None,
            max_frame: DEFAULT_MAX_FRAME,
            machine_sessions: DEFAULT_MACHINE_SESSIONS,
            sessions: DEFAULT_SESSIONS,
        }
    }
}

impl McpOptions {
    /// The caps hold (the settings reader checks them too; a helper built in code is held to the same).
    pub fn check(&self) -> Result<(), OpenError> {
        if !(1..=MAX_FRAME_CAP).contains(&self.max_frame)
            || !(1..=MACHINE_SESSIONS_CAP).contains(&self.machine_sessions)
            || !(1..=SESSIONS_CAP).contains(&self.sessions)
        {
            return Err(open_error("mcp", "a limit is outside its cap"));
        }
        Ok(())
    }
}

/// The helper's MCP counts: numbers only, never a frame's bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct McpCounts {
    /// Sessions accepted (the child running).
    pub sessions: u64,
    /// Hellos refused.
    pub refused: u64,
    /// Frames carried to the child and back.
    pub frames_up: u64,
    pub frames_down: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    /// Frames holding a raw newline, dropped.
    pub dropped: u64,
    /// Sessions closed with [`LIMIT`].
    pub limit: u64,
    /// Sessions closed idle.
    pub idle: u64,
    /// Rollovers honored (a lease moved to a new key).
    pub rolled: u64,
    /// Resume secrets reused or presented from another binding (each burned its lease).
    pub burned: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub sessions: AtomicU64,
    pub refused: AtomicU64,
    pub frames_up: AtomicU64,
    pub frames_down: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub dropped: AtomicU64,
    pub limit: AtomicU64,
    pub idle: AtomicU64,
    pub rolled: AtomicU64,
    pub burned: AtomicU64,
}

pub(crate) fn bump(counter: &AtomicU64, by: u64) {
    counter.fetch_add(by, Ordering::Relaxed);
}

/// A handle on the helper's MCP counters.
#[derive(Debug, Clone, Default)]
pub struct McpStats(Arc<Counters>);

impl McpStats {
    pub fn counts(&self) -> McpCounts {
        let c = &self.0;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        McpCounts {
            sessions: get(&c.sessions),
            refused: get(&c.refused),
            frames_up: get(&c.frames_up),
            frames_down: get(&c.frames_down),
            bytes_up: get(&c.bytes_up),
            bytes_down: get(&c.bytes_down),
            dropped: get(&c.dropped),
            limit: get(&c.limit),
            idle: get(&c.idle),
            rolled: get(&c.rolled),
            burned: get(&c.burned),
        }
    }
}

/// The helper's side of `vulpine/mcp/1`.
#[derive(Clone)]
pub struct McpHandler {
    gate: Gate,
    options: Arc<McpOptions>,
    stats: McpStats,
    secrets: Arc<Secrets>,
}

impl fmt::Debug for McpHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpHandler")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// How a shim pipe ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Done,
    Limit,
    Idle,
}

impl McpHandler {
    pub fn new(gate: Gate, options: McpOptions) -> Self {
        McpHandler {
            gate,
            options: Arc::new(options),
            stats: McpStats::default(),
            secrets: Arc::default(),
        }
    }

    pub fn stats(&self) -> McpStats {
        self.stats.clone()
    }

    /// Answer `word`, finish the stream and close: nothing was spawned.
    async fn refuse(&self, conn: &dyn Session, send: &mut dyn SendPipe, word: &str) {
        self.refuse_with(conn, send, word, crate::REFUSED).await;
    }

    async fn refuse_with(
        &self,
        conn: &dyn Session,
        send: &mut dyn SendPipe,
        word: &str,
        code: u32,
    ) {
        bump(&self.stats.0.refused, 1);
        let answer = Answer::Refuse(word.to_string()).to_json();
        let _sent = wire::write_len32(send, &answer, MAX_HELLO).await;
        let _finished = send.finish();
        let _read = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
        conn.close(code, b"refused");
    }

    fn spawn_child(
        &self,
        subject: &str,
        spoken: &str,
        project: Option<&str>,
    ) -> Option<tokio::process::Child> {
        let command = self.options.command.as_ref()?;
        let mut lease = [0u8; 16];
        SystemRandom::new().fill(&mut lease).ok()?;
        let lease: String = lease.iter().map(|b| format!("{b:02x}")).collect();
        let project = project.map(|tag| ["--project", tag]);
        tokio::process::Command::new(&command.program)
            .args(&command.args)
            .args(["--subject", subject, "--label", spoken, "--lease", &lease])
            .args(project.iter().flatten())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .ok()
    }
}

impl ProtocolHandler for McpHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.serve(Arc::new(crate::session::IrohSession::new(conn)))
            .await;
        Ok(())
    }
}

impl McpHandler {
    /// Serve one `vulpine/mcp/1` session on `conn`, a reach session the accept rule admitted from an MCP delegation,
    /// on any carrier: check its hello, then start or resume its lease.
    pub async fn serve(&self, conn: Arc<dyn Session>) {
        // The gate admitted this key from an MCP admission; without one (it cannot happen) close as a role refusal.
        let admitted = crate::session::endpoint_id(&conn.peer())
            .and_then(|remote| Some((remote, self.gate.mcp_session(remote)?)));
        let Some((remote, (live, machine))) = admitted else {
            conn.close(ROLE, b"role");
            return;
        };
        let Ok(Ok(pipe)) = tokio::time::timeout(HELLO_TIMEOUT, conn.accept_bi()).await else {
            conn.close(DONE, b"no hello");
            return;
        };
        let mut send = pipe.send;
        let mut recv = FrameReader::new(pipe.recv);
        let hello = match tokio::time::timeout(HELLO_TIMEOUT, recv.read_len32(MAX_HELLO)).await {
            Ok(Ok(Some(hello))) => hello,
            Ok(Err(FrameError::TooLarge(_))) => {
                bump(&self.stats.0.limit, 1);
                conn.close(LIMIT, b"limit");
                return;
            }
            _ => {
                conn.close(DONE, b"no hello");
                return;
            }
        };
        let (hello, framing) = match check_hello(&hello, &live.kind) {
            Ok(checked) => checked,
            Err(word) => {
                self.refuse(conn.as_ref(), send.as_mut(), word).await;
                return;
            }
        };
        let session = Admitted {
            conn: &conn,
            remote,
            send,
            recv,
            framing,
            live: &live,
        };
        match (hello.resume.as_deref(), live.rollover) {
            (Some(secret), _) => self.resume(session, &hello, secret).await,
            // A rollover admission is only for a hello that resumes a lease.
            (None, true) => {
                let Admitted { mut send, .. } = session;
                self.refuse(conn.as_ref(), send.as_mut(), "resume").await;
            }
            (None, false) => self.open(session, &hello, &machine).await,
        }
    }
}

/// One admitted session whose hello passed.
struct Admitted<'a> {
    conn: &'a Arc<dyn Session>,
    /// The session's key as iroh's id: what the delegation ledger is keyed by.
    remote: EndpointId,
    send: Box<dyn SendPipe>,
    recv: FrameReader,
    framing: Framing,
    live: &'a crate::delegate::McpLive,
}

impl McpHandler {
    fn accept_frame(&self, framing: Framing, resume: String, live_until: u64) -> Vec<u8> {
        Answer::Accept(Accept {
            v: VERSION,
            lease_ok: true,
            resume: Some(resume),
            max_frame: u32::try_from(self.options.max_frame).unwrap_or(u32::MAX),
            framing: framing.word().to_string(),
            roll_in_s: Some(roll_in(live_until, crate::pairing::now_secs())),
        })
        .to_json()
    }

    /// A fresh session: run the connector child, start the lease, hand out its first resume secret.
    async fn open(&self, session: Admitted<'_>, hello: &Hello, machine: &str) {
        let Admitted {
            conn,
            remote,
            mut send,
            recv,
            framing,
            live,
        } = session;
        let Some(subject) = subject_for(machine, &live.kind) else {
            self.refuse(conn.as_ref(), send.as_mut(), "grant").await;
            return;
        };
        let spoken = match &hello.label {
            Some(label) => format!("{label} on {machine}"),
            None => machine.to_string(),
        };
        let (Some(child), Some((raw, word))) = (
            self.spawn_child(&subject, &spoken, hello.project.as_deref()),
            Secrets::mint(),
        ) else {
            self.refuse(conn.as_ref(), send.as_mut(), "gateway").await;
            return;
        };
        let accept = self.accept_frame(framing, word, live.live_until);
        if wire::write_len32(send.as_mut(), &accept, MAX_HELLO)
            .await
            .is_err()
        {
            return;
        }
        let binding = Binding {
            signer: live.signer,
            kind: live.kind.clone(),
            project: hello.project.clone(),
        };
        let max = self.options.max_frame;
        let stats = Arc::clone(&self.stats.0);
        let at = (conn, remote);
        let Some(lease) = Lease::start(binding, child, at, send, framing, max, stats) else {
            conn.close(DONE, b"gateway");
            return;
        };
        self.secrets
            .register(&raw, &lease, live.live_until + crate::delegate::SKEW_SECS);
        bump(&self.stats.0.sessions, 1);
        lease.serve(conn.as_ref(), recv, framing, 0).await;
    }

    /// A rollover: spend the secret, move its lease to this connection and hand out a fresh secret. A spent secret,
    /// or one from another binding, burns the lease (its live connection closed REVOKED).
    async fn resume(&self, session: Admitted<'_>, hello: &Hello, secret: &str) {
        let Admitted {
            conn,
            remote,
            mut send,
            recv,
            framing,
            live,
        } = session;
        let binding = Binding {
            signer: live.signer,
            kind: live.kind.clone(),
            project: hello.project.clone(),
        };
        let now = crate::pairing::now_secs();
        let lease = match self.secrets.take(secret, &binding, now) {
            Ok(lease) => lease,
            Err(Refused::Unknown) => {
                self.refuse(conn.as_ref(), send.as_mut(), "resume").await;
                return;
            }
            Err(Refused::Burned(lease)) => {
                bump(&self.stats.0.burned, 1);
                lease.end(crate::mcp_lease::LeaseEnd::Revoked);
                self.refuse_with(conn.as_ref(), send.as_mut(), "resume", REVOKED)
                    .await;
                return;
            }
        };
        let Some((raw, word)) = Secrets::mint() else {
            self.refuse(conn.as_ref(), send.as_mut(), "gateway").await;
            return;
        };
        let accept = self.accept_frame(framing, word, live.live_until);
        if wire::write_len32(send.as_mut(), &accept, MAX_HELLO)
            .await
            .is_err()
        {
            return;
        }
        let Some((old, gen)) = lease.roll((conn, remote), send, framing).await else {
            conn.close(DONE, b"ended");
            return;
        };
        self.secrets
            .register(&raw, &lease, live.live_until + crate::delegate::SKEW_SECS);
        self.gate.move_mcp_lease(old, remote);
        bump(&self.stats.0.rolled, 1);
        lease.serve(conn.as_ref(), recv, framing, gen).await;
    }
}

/// Run `up` and `down` together: `down` ending ends the session; `up` ending cleanly waits for `down` (the far end
/// answers what it was sent); `up` ending on a cap ends it at once; no activity for `idle` ends it idle.
async fn until_done(
    up: impl std::future::Future<Output = End>,
    down: impl std::future::Future<Output = End>,
    activity: &Notify,
    idle: Duration,
) -> End {
    tokio::pin!(up, down);
    let mut up_done = false;
    loop {
        let quiet = async {
            loop {
                if tokio::time::timeout(idle, activity.notified())
                    .await
                    .is_err()
                {
                    return;
                }
            }
        };
        tokio::select! {
            end = &mut up, if !up_done => {
                if end != End::Done {
                    return end;
                }
                up_done = true;
            }
            end = &mut down => return end,
            () = quiet => return End::Idle,
        }
    }
}

/// Read one session frame in the session's framing.
pub(crate) async fn read_frame(
    reader: &mut FrameReader,
    framing: Framing,
    max: usize,
) -> Result<Option<Vec<u8>>, FrameError> {
    match framing {
        Framing::Len32 => reader.read_len32(max).await,
        Framing::Ndjson => reader.read_line(max).await,
    }
}

/// Write one session frame in the session's framing.
pub(crate) async fn write_frame(
    writer: &mut dyn SendPipe,
    framing: Framing,
    frame: &[u8],
    max: usize,
) -> Result<(), FrameError> {
    match framing {
        Framing::Len32 => wire::write_len32(writer, frame, max).await,
        Framing::Ndjson => wire::write_line(writer, frame).await,
    }
}

/// Why a shim session could not open or carry its frames. Details are iroh's words or closed phrases; never a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpError {
    /// The connection or the stream could not be opened, or closed.
    Connect(String),
    /// The helper refused the hello with this word.
    Refused(String),
    /// A frame that breaks the protocol.
    Protocol(&'static str),
    /// A line from the host over the session's `max_frame`.
    Limit,
}

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            McpError::Connect(detail) => write!(f, "mcp: {detail}"),
            McpError::Refused(word) => write!(f, "mcp: refused ({word})"),
            McpError::Protocol(what) => write!(f, "mcp: {what}"),
            McpError::Limit => f.write_str("mcp: a message over the session's frame cap"),
        }
    }
}

impl std::error::Error for McpError {}

/// What a shim's pipe carried.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PipeCounts {
    pub up: u64,
    pub down: u64,
    /// Frames from the helper holding a raw newline, dropped (stdio's MUST).
    pub dropped: u64,
}

/// The shim's side of one session: the reach session it rides (any carrier's), its stream and the
/// helper's accept.
pub struct McpSession {
    conn: Arc<dyn Session>,
    send: Box<dyn SendPipe>,
    recv: FrameReader,
    accept: Accept,
    framing: Framing,
}

impl fmt::Debug for McpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpSession")
            .field("accept", &self.accept)
            .finish_non_exhaustive()
    }
}

impl McpSession {
    /// Dial `addr` on `vulpine/mcp/1` (with the session's delegated key), send `hello` and read the answer. A refusal
    /// closes the connection and returns [`McpError::Refused`].
    pub async fn dial(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        hello: &Hello,
    ) -> Result<Self, McpError> {
        let conn = endpoint
            .connect(addr, MCP_ALPN)
            .await
            .map_err(|err| McpError::Connect(format!("connect: {err}")))?;
        Self::open(Arc::new(crate::session::IrohSession::new(conn)), hello).await
    }

    /// Start an MCP session on `conn`, a reach session for `vulpine/mcp/1` on any carrier: open its stream, send
    /// `hello` and read the answer. A refusal closes the session and returns [`McpError::Refused`].
    pub async fn open(conn: Arc<dyn Session>, hello: &Hello) -> Result<Self, McpError> {
        let pipe = conn
            .open_bi()
            .await
            .map_err(|err| McpError::Connect(format!("stream: {}", err.detail)))?;
        let mut send = pipe.send;
        let mut recv = FrameReader::new(pipe.recv);
        let bytes = serde_json::to_vec(hello).map_err(|_| McpError::Protocol("hello"))?;
        wire::write_len32(send.as_mut(), &bytes, MAX_HELLO)
            .await
            .map_err(|err| McpError::Connect(err.to_string()))?;
        let answer = tokio::time::timeout(HELLO_TIMEOUT, recv.read_len32(MAX_HELLO))
            .await
            .map_err(|_| McpError::Protocol("no answer to the hello"))?
            .map_err(|_| McpError::Protocol("no answer to the hello"))?
            .ok_or(McpError::Protocol("no answer to the hello"))?;
        match Answer::parse(&answer)? {
            Answer::Accept(accept) => {
                let framing = Framing::from_word(&accept.framing)
                    .filter(|f| {
                        hello.framing.is_empty() || hello.framing.iter().any(|w| w == f.word())
                    })
                    .ok_or(McpError::Protocol("the accept names a framing not offered"))?;
                Ok(McpSession {
                    conn,
                    send,
                    recv,
                    accept,
                    framing,
                })
            }
            Answer::Refuse(word) => {
                conn.close(DONE, b"refused");
                Err(McpError::Refused(word))
            }
        }
    }

    pub fn accept(&self) -> &Accept {
        &self.accept
    }

    /// The reach session this MCP session rides.
    pub fn session(&self) -> &Arc<dyn Session> {
        &self.conn
    }

    /// Split into the reach session and the stream's halves (a test writes bytes the pipe never would).
    pub fn into_parts(self) -> (Arc<dyn Session>, Box<dyn SendPipe>, FrameReader) {
        (self.conn, self.send, self.recv)
    }

    /// Pipe the host's newline-delimited JSON-RPC (`input`, its stdin) to the session and the session's frames back
    /// as lines (`output`, its stdout) until the helper finishes the stream. Empty lines are skipped; a line over the
    /// session's `max_frame` ends the pipe ([`McpError::Limit`]).
    pub async fn pipe<R, W>(self, mut input: R, mut output: W) -> Result<PipeCounts, McpError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let McpSession {
            conn,
            mut send,
            mut recv,
            accept,
            framing,
        } = self;
        let max = usize::try_from(accept.max_frame).unwrap_or(MAX_FRAME_CAP);
        let activity = Notify::new();
        let up_count = AtomicU64::new(0);
        let mut counts = PipeCounts::default();
        let mut limit = false;
        let up = async {
            loop {
                let line = match read_line(&mut input, max).await {
                    Ok(Some(line)) => line,
                    Ok(None) => {
                        let _finished = send.finish();
                        return End::Done;
                    }
                    Err(FrameError::TooLarge(_)) => return End::Limit,
                    Err(_) => return End::Done,
                };
                if line.is_empty() {
                    continue;
                }
                activity.notify_one();
                if write_frame(send.as_mut(), framing, &line, max)
                    .await
                    .is_err()
                {
                    return End::Done;
                }
                up_count.fetch_add(1, Ordering::Relaxed);
            }
        };
        let down = async {
            loop {
                let frame = match read_frame(&mut recv, framing, max).await {
                    Ok(Some(frame)) => frame,
                    Ok(None) | Err(_) => return End::Done,
                };
                activity.notify_one();
                if frame.contains(&b'\n') {
                    counts.dropped += 1;
                    continue;
                }
                if write_line(&mut output, &frame).await.is_err() || output.flush().await.is_err() {
                    return End::Done;
                }
                counts.down += 1;
            }
        };
        match until_done(up, down, &activity, IDLE).await {
            End::Limit => limit = true,
            End::Done | End::Idle => {}
        }
        counts.up = up_count.load(Ordering::Relaxed);
        conn.close(DONE, b"done");
        if limit {
            return Err(McpError::Limit);
        }
        Ok(counts)
    }
}

#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
