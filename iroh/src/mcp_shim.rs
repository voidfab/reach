//! The shim's side of an agent
//! session, the host's `mcp`. The host speaks newline-delimited JSON-RPC on the shim's stdin and stdout; the shim
//! carries each line as one frame of `vulpine/mcp/1` and each frame back as one line. MCP itself ends on the gateway host.
//!
//! - **Opening a session** ([`SignerDialer`]): mint a fresh key in memory and the machine's agent-signer delegation for
//!   it (the kind word as the service), have the SIGNER present it from its own connection (op 3, so the helper knows
//!   the key before a relay sees it), and
//!   only then bind the fresh key and dial. The ephemeral key reaches no relay before the helper knows it.
//! - **The rollover**: the accept names a resume secret and `roll_in_s`; when that time comes the shim opens a new
//!   session the same way with op 3's rollover flag and the secret in its hello, writes to the new stream from then on,
//!   finishes the old one, and keeps reading the old one until the helper finishes it. A refused rollover is not
//!   retried (the old connection runs to its cap); a failed one is retried after [`Timing::roll_retry`].
//! - **When the gateway cannot be reached**: each request is answered by the shim itself with a JSON-RPC error
//!   (`-32000`, data `{"reason": "unreachable"}`), keeping only its `id`; a notification gets nothing. The shim dials
//!   at the host's first message and, after a failed dial, again on a later message once the backoff has passed
//!   (§7's one reconnect policy: 1 s, x1.5, 15 s cap). It never queues a message for later. A session lost with
//!   requests still unanswered answers each of them the same way.
//! - **The project tag**: BLAKE3 keyed by a random per-machine salt kept in the signer's folder
//!   ([`PROJECT_SALT_FILE`], 0600, never sent), over `CLAUDE_PROJECT_DIR` or else the working folder; 8 bytes,
//!   base64url. Opaque to the helper and the gateway: it only lets a reply held for an ended session find that agent's
//!   next session in the same project.
//!
//! stdout carries MCP messages only (the stdio binding's MUST). Nothing here logs a key, a secret, a path or a frame.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::future::Future;
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use iroh::{Endpoint, EndpointAddr};
use reach_core::session::{SendPipe, Session};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::delegate::{delegate_mcp_at, present_for, PresentError};
use crate::framing::{read_line, write_line, FrameError};
use crate::mcp::{
    b64url, read_frame, write_frame, Framing, Hello, McpError, McpSession, DONE, MAX_FRAME_CAP,
};
use crate::pairing::{now_secs, Store};
use crate::EndpointPlan;

/// The per-machine salt of the project tag, in the signer's folder.
pub const PROJECT_SALT_FILE: &str = "mcp-project.salt";
/// The JSON-RPC error code of the shim's own answers.
pub const UNREACHABLE: i64 = -32000;
/// How long a freshly bound endpoint may take to reach its home relay before it dials anyway.
const HOME_WAIT: Duration = Duration::from_secs(3);
/// How long the shim waits for the helper to finish the session after the host closed stdin.
pub const CLOSE_GRACE: Duration = Duration::from_secs(5);

/// The machine's project-tag salt: read from `<dir>/mcp-project.salt`, or made (32 random bytes, 0600, exclusive
/// create) on first use. A salt file readable by others is refused.
pub fn project_salt(dir: &Path) -> io::Result<[u8; 32]> {
    let path = dir.join(PROJECT_SALT_FILE);
    let read = |path: &Path| -> io::Result<Option<[u8; 32]>> {
        let text =
            crate::pairing::read_private(path).map_err(|err| io::Error::other(err.to_string()))?;
        let Some(text) = text else {
            return Ok(None);
        };
        let bytes = crate::pairing::unhex(text.trim()).and_then(|b| <[u8; 32]>::try_from(b).ok());
        bytes
            .map(Some)
            .ok_or_else(|| io::Error::other("the project salt is not 32 hex bytes"))
    };
    if let Some(salt) = read(&path)? {
        return Ok(salt);
    }
    let mut salt = [0u8; 32];
    SystemRandom::new()
        .fill(&mut salt)
        .map_err(|_| io::Error::other("no randomness for the project salt"))?;
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
    {
        Ok(mut file) => {
            file.write_all(format!("{}\n", crate::pairing::hex(&salt)).as_bytes())?;
            file.sync_all()?;
            Ok(salt)
        }
        // Another shim made it first: use that one.
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            read(&path)?.ok_or_else(|| io::Error::other("the project salt vanished"))
        }
        Err(err) => Err(err),
    }
}

/// The project tag of `folder` under `salt`: the first 8 bytes of keyed BLAKE3 over the folder's bytes, base64url.
pub fn project_tag(salt: &[u8; 32], folder: &Path) -> String {
    let hash = blake3::keyed_hash(salt, folder.as_os_str().as_bytes());
    b64url(&hash.as_bytes()[..8])
}

/// The folder the project tag names: `CLAUDE_PROJECT_DIR` when set and not empty, else the working folder.
pub fn project_folder() -> Option<PathBuf> {
    match std::env::var_os("CLAUDE_PROJECT_DIR") {
        Some(dir) if !dir.is_empty() => Some(PathBuf::from(dir)),
        _ => std::env::current_dir().ok(),
    }
}

/// The shim's clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// The first redial delay after a failed dial; each failure multiplies it by 1.5, up to `cap`.
    pub first: Duration,
    pub cap: Duration,
    /// The most one dial (op 3, the connect, the hello) may take.
    pub dial: Duration,
    /// How long after a failed (not refused) rollover the shim tries again.
    pub roll_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            first: Duration::from_secs(1),
            cap: Duration::from_secs(15),
            dial: Duration::from_secs(10),
            roll_retry: Duration::from_secs(30),
        }
    }
}

/// An opened session and the ephemeral endpoint that carries it (closed when the session is done).
pub struct Opened {
    pub session: McpSession,
    pub endpoint: Endpoint,
}

/// How the shim opens a session: fresh (`resume` None) or as a rollover carrying the previous accept's secret.
pub trait Dialer {
    fn open(
        &mut self,
        resume: Option<String>,
    ) -> impl Future<Output = Result<Opened, McpError>> + Send;
}

/// The real dialer: the machine's agent-signer store, the paired gateway, and the hello every session sends.
pub struct SignerDialer {
    pub store: Store,
    pub gateway: EndpointAddr,
    /// How each endpoint (the signer's for op 3, then the session's) is bound.
    pub plan: Box<dyn Fn() -> EndpointPlan + Send + Sync>,
    pub hello: Hello,
    pub ttl_secs: u64,
}

fn connect_error(err: impl std::fmt::Display) -> McpError {
    McpError::Connect(err.to_string())
}

impl Dialer for SignerDialer {
    async fn open(&mut self, resume: Option<String>) -> Result<Opened, McpError> {
        // The signer key is read for each delegation and dropped as soon as op 3 is done.
        let signer = self.store.secret_key().map_err(connect_error)?;
        let delegated = delegate_mcp_at(
            &signer,
            self.gateway.id,
            &self.hello.kind,
            self.ttl_secs,
            now_secs(),
        )
        .map_err(McpError::Connect)?;
        let signer_ep = crate::bind_with_key((self.plan)(), signer)
            .await
            .map_err(connect_error)?;
        let _homed = tokio::time::timeout(HOME_WAIT, signer_ep.online()).await;
        let presented = present_for(
            &signer_ep,
            self.gateway.clone(),
            &delegated.signed,
            resume.is_some(),
        )
        .await;
        let _closed = tokio::time::timeout(Duration::from_secs(2), signer_ep.close()).await;
        match presented {
            Ok(()) => {}
            Err(PresentError::Refused(refusal)) => {
                return Err(McpError::Refused(refusal.word().into()))
            }
            Err(err) => return Err(connect_error(err)),
        }
        // Only now does the session's key exist on the wire.
        let endpoint = crate::bind_with_key((self.plan)(), delegated.key)
            .await
            .map_err(connect_error)?;
        let _homed = tokio::time::timeout(HOME_WAIT, endpoint.online()).await;
        let mut hello = self.hello.clone();
        hello.resume = resume;
        match McpSession::dial(&endpoint, self.gateway.clone(), &hello).await {
            Ok(session) => Ok(Opened { session, endpoint }),
            Err(err) => {
                let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
                Err(err)
            }
        }
    }
}

/// What one shim run carried: numbers only.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ShimCounts {
    /// Lines from the host carried as frames.
    pub up: u64,
    /// Frames carried back as lines.
    pub down: u64,
    /// Frames from the helper holding a raw newline, dropped.
    pub dropped: u64,
    /// Requests the shim answered itself (`unreachable`, or `limit` for a line over the session's cap).
    pub answered: u64,
    /// Sessions dialed (fresh) and rolled over.
    pub dials: u64,
    pub rolled: u64,
}

enum Event {
    Line(Vec<u8>),
    InputEnd,
    InputLimit,
    Frame(u64, Vec<u8>),
    Closed(u64),
}

struct Live {
    gen: u64,
    conn: Arc<dyn Session>,
    send: Box<dyn SendPipe>,
    framing: Framing,
    max: usize,
    resume: Option<String>,
    roll_at: Option<Instant>,
    endpoint: Endpoint,
}

/// A session rolled away, still delivering until the helper finishes it.
struct Old {
    gen: u64,
    conn: Arc<dyn Session>,
    endpoint: Endpoint,
}

/// The JSON text of a message's `id` when it is a request (`method` and a non-null `id`), or a response (`id`, no
/// `method`) when `response`.
fn message_id(bytes: &[u8], response: bool) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let object = value.as_object()?;
    let id = object.get("id").filter(|id| !id.is_null())?;
    (object.contains_key("method") != response).then(|| id.to_string())
}

/// The shim's own answer to the request `id` (its JSON text).
fn own_answer(id: &str, reason: &str) -> Vec<u8> {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{UNREACHABLE},\"message\":\"the vulpine gateway cannot \
         be reached\",\"data\":{{\"reason\":\"{reason}\"}}}}}}"
    )
    .into_bytes()
}

fn close_later(conn: Arc<dyn Session>, endpoint: Endpoint) {
    conn.close(DONE, b"done");
    tokio::spawn(async move {
        let _closed = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    });
}

struct Shim<'a, D, W> {
    dialer: &'a mut D,
    output: W,
    timing: Timing,
    tx: mpsc::Sender<Event>,
    live: Option<Live>,
    old: Vec<Old>,
    next_gen: u64,
    next_dial: Instant,
    delay: Duration,
    inflight: HashSet<String>,
    counts: ShimCounts,
    /// Set when the host closed stdin: the run ends once the session is finished, or at this deadline.
    end_by: Option<Instant>,
    broken: bool,
}

impl<D: Dialer, W: AsyncWrite + Unpin> Shim<'_, D, W> {
    async fn emit(&mut self, line: &[u8]) {
        if write_line(&mut self.output, line).await.is_err() || self.output.flush().await.is_err() {
            self.broken = true;
        }
    }

    async fn answer(&mut self, id: &str, reason: &str) {
        self.counts.answered += 1;
        self.emit(&own_answer(id, reason)).await;
    }

    fn install(&mut self, opened: Opened) {
        let accept = opened.session.accept().clone();
        let framing = Framing::from_word(&accept.framing).unwrap_or(Framing::Len32);
        let max = usize::try_from(accept.max_frame).unwrap_or(MAX_FRAME_CAP);
        let (conn, send, mut recv) = opened.session.into_parts();
        let gen = self.next_gen;
        self.next_gen += 1;
        let tx = self.tx.clone();
        tokio::spawn(async move {
            while let Ok(Some(frame)) = read_frame(&mut recv, framing, max).await {
                if tx.send(Event::Frame(gen, frame)).await.is_err() {
                    return;
                }
            }
            let _sent = tx.send(Event::Closed(gen)).await;
        });
        let roll_at = accept
            .roll_in_s
            .filter(|_| accept.resume.is_some() && self.end_by.is_none())
            .map(|secs| Instant::now() + Duration::from_secs(secs));
        self.live = Some(Live {
            gen,
            conn,
            send,
            framing,
            max,
            resume: accept.resume,
            roll_at,
            endpoint: opened.endpoint,
        });
    }

    async fn dial(&mut self) {
        self.counts.dials += 1;
        match tokio::time::timeout(self.timing.dial, self.dialer.open(None)).await {
            Ok(Ok(opened)) => {
                self.install(opened);
                self.delay = self.timing.first;
            }
            _ => {
                self.next_dial = Instant::now() + self.delay;
                self.delay = self.delay.mul_f32(1.5).min(self.timing.cap);
            }
        }
    }

    /// The live session is gone: every request still unanswered is answered `unreachable`.
    async fn lost(&mut self) {
        if let Some(live) = self.live.take() {
            close_later(live.conn, live.endpoint);
        }
        let mut ids: Vec<String> = self.inflight.drain().collect();
        ids.sort();
        for id in ids {
            self.answer(&id, "unreachable").await;
        }
    }

    async fn line(&mut self, line: Vec<u8>) {
        if line.is_empty() {
            return;
        }
        let id = message_id(&line, false);
        if self.live.is_none() && Instant::now() >= self.next_dial {
            self.dial().await;
        }
        if let Some(live) = self.live.as_mut() {
            let fits = line.len() <= live.max;
            let sent = fits
                && write_frame(live.send.as_mut(), live.framing, &line, live.max)
                    .await
                    .is_ok();
            if !fits {
                if let Some(id) = id {
                    self.answer(&id, "limit").await;
                }
                return;
            }
            if sent {
                self.counts.up += 1;
                if let Some(id) = id {
                    self.inflight.insert(id);
                }
                return;
            }
            self.lost().await;
        }
        if let Some(id) = id {
            self.answer(&id, "unreachable").await;
        }
    }

    async fn frame(&mut self, frame: Vec<u8>) {
        if frame.contains(&b'\n') {
            self.counts.dropped += 1;
            return;
        }
        if let Some(id) = message_id(&frame, true) {
            self.inflight.remove(&id);
        }
        self.counts.down += 1;
        self.emit(&frame).await;
    }

    async fn closed(&mut self, gen: u64) {
        if self.live.as_ref().is_some_and(|live| live.gen == gen) {
            self.lost().await;
        } else if let Some(at) = self.old.iter().position(|old| old.gen == gen) {
            let old = self.old.swap_remove(at);
            close_later(old.conn, old.endpoint);
        }
    }

    async fn roll(&mut self) {
        let Some(secret) = self.live.as_ref().and_then(|live| live.resume.clone()) else {
            return;
        };
        let rolled = tokio::time::timeout(self.timing.dial, self.dialer.open(Some(secret))).await;
        let retry = Instant::now() + self.timing.roll_retry;
        match rolled {
            Ok(Ok(opened)) => {
                if let Some(mut old) = self.live.take() {
                    let _finished = old.send.finish();
                    self.old.push(Old {
                        gen: old.gen,
                        conn: old.conn,
                        endpoint: old.endpoint,
                    });
                }
                self.install(opened);
                self.counts.rolled += 1;
            }
            // Refused: the old connection runs to its cap; a lost session then dials fresh.
            Ok(Err(McpError::Refused(_))) => {
                if let Some(live) = self.live.as_mut() {
                    live.roll_at = None;
                }
            }
            _ => {
                if let Some(live) = self.live.as_mut() {
                    live.roll_at = Some(retry);
                }
            }
        }
    }

    async fn input_end(&mut self) {
        self.end_by = Some(Instant::now() + CLOSE_GRACE);
        if let Some(live) = self.live.as_mut() {
            live.roll_at = None;
            let _finished = live.send.finish();
        }
    }

    fn done(&self) -> bool {
        self.broken || (self.end_by.is_some() && self.live.is_none())
    }

    fn shut(&mut self) {
        if let Some(live) = self.live.take() {
            close_later(live.conn, live.endpoint);
        }
        for old in self.old.drain(..) {
            close_later(old.conn, old.endpoint);
        }
    }
}

/// Run one agent session's shim: the host's lines from `input` (its stdin) to the gateway, the gateway's frames to
/// `output` (its stdout), until the host closes stdin and the session is finished. A line over
/// [`MAX_FRAME_CAP`] from the host ends the run ([`McpError::Limit`]); every other trouble is answered per request.
pub async fn run_shim<D, R, W>(
    dialer: &mut D,
    input: R,
    output: W,
    timing: Timing,
) -> Result<ShimCounts, McpError>
where
    D: Dialer,
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin,
{
    let (tx, mut rx) = mpsc::channel(64);
    let lines = tx.clone();
    let reader = tokio::spawn(async move {
        let mut input = input;
        loop {
            let event = match read_line(&mut input, MAX_FRAME_CAP).await {
                Ok(Some(line)) => Event::Line(line),
                Err(FrameError::TooLarge(_)) => Event::InputLimit,
                Ok(None) | Err(_) => Event::InputEnd,
            };
            let last = !matches!(event, Event::Line(_));
            if lines.send(event).await.is_err() || last {
                return;
            }
        }
    });
    let mut shim = Shim {
        dialer,
        output,
        timing,
        tx,
        live: None,
        old: Vec::new(),
        next_gen: 0,
        next_dial: Instant::now(),
        delay: timing.first,
        inflight: HashSet::new(),
        counts: ShimCounts::default(),
        end_by: None,
        broken: false,
    };
    let mut result = Ok(());
    while !shim.done() {
        let roll_at = shim.live.as_ref().and_then(|live| live.roll_at);
        let end_by = shim.end_by;
        let roll = async move {
            match roll_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        let deadline = async move {
            match end_by {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            event = rx.recv() => match event {
                Some(Event::Line(line)) => shim.line(line).await,
                Some(Event::InputEnd) => shim.input_end().await,
                Some(Event::InputLimit) | None => {
                    result = Err(McpError::Limit);
                    break;
                }
                Some(Event::Frame(_gen, frame)) => shim.frame(frame).await,
                Some(Event::Closed(gen)) => shim.closed(gen).await,
            },
            () = roll => shim.roll().await,
            () = deadline => break,
        }
    }
    reader.abort();
    shim.shut();
    result.map(|()| shim.counts)
}

#[cfg(test)]
#[path = "mcp_shim_tests.rs"]
mod tests;
