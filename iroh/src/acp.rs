//! `vulpine/acp/1`, bilateral ACP transport over reach.
//!
//! Each ACP session is one bidirectional QUIC stream carrying newline-delimited JSON-RPC frames unchanged (ACP over
//! stdio framing, no payload mutation). The accept rule ([`crate::helper::Gate`]) enforces `Role::Client` / `"acp"`
//! grant (or a valid delegation covering `acp`) before a byte of the protocol is read. A configurable, bounded idle
//! timeout closes silent sessions cleanly without leaving hanging tasks.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr};
use reach_core::frame::{write_line, FrameError, FrameReader};
use reach_core::session::{BoxFuture, Ended, RecvPipe, SendPipe, Session};
use reach_core::PeerId;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Notify;

use crate::framing::read_line;
use crate::session::IrohSession;
use crate::{open_error, ChildCommand, OpenError, Pipe};

pub use crate::roles::ACP_ALPN;

/// The close code an ACP session ends with on clean EOF or idle timeout.
pub const DONE: u32 = 0;
/// The close code when an ACP frame exceeds `max_line`.
pub const LIMIT: u32 = 7;
/// Default idle timeout with no frame activity in either direction.
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Minimum configurable idle timeout.
pub const MIN_IDLE_TIMEOUT: Duration = Duration::from_millis(10);
/// Maximum configurable idle timeout.
pub const MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(3600);
/// Default maximum bytes per newline-delimited JSON-RPC frame (excluding `\n`).
pub const DEFAULT_MAX_LINE: usize = 1024 * 1024;
/// Upper bound for `max_line`.
pub const MAX_LINE_CAP: usize = 16 * 1024 * 1024;

/// Why an ACP session could not open or failed mid-stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcpError {
    Connect(String),
    Ended(Ended),
    Protocol(&'static str),
    Limit,
}

impl fmt::Display for AcpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcpError::Connect(detail) => write!(f, "acp: {detail}"),
            AcpError::Ended(ended) => write!(f, "acp: {ended}"),
            AcpError::Protocol(what) => write!(f, "acp: {what}"),
            AcpError::Limit => f.write_str("acp: a frame exceeded max_line"),
        }
    }
}

impl std::error::Error for AcpError {}

/// Counters for accepted `vulpine/acp/1` sessions (numbers only, never frame bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AcpCounts {
    pub sessions: u64,
    pub refused: u64,
    pub frames_up: u64,
    pub frames_down: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub limit: u64,
    pub idle: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Counters {
    pub sessions: AtomicU64,
    pub refused: AtomicU64,
    pub frames_up: AtomicU64,
    pub frames_down: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub limit: AtomicU64,
    pub idle: AtomicU64,
}

fn bump(counter: &AtomicU64, by: u64) {
    counter.fetch_add(by, Ordering::Relaxed);
}

/// Handle to live `vulpine/acp/1` counters.
#[derive(Debug, Clone, Default)]
pub struct AcpStats(Arc<Counters>);

impl AcpStats {
    pub fn counts(&self) -> AcpCounts {
        let c = &self.0;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        AcpCounts {
            sessions: get(&c.sessions),
            refused: get(&c.refused),
            frames_up: get(&c.frames_up),
            frames_down: get(&c.frames_down),
            bytes_up: get(&c.bytes_up),
            bytes_down: get(&c.bytes_down),
            limit: get(&c.limit),
            idle: get(&c.idle),
        }
    }
}

/// Pluggable async handler invoked for each accepted `vulpine/acp/1` stream.
pub type AcpPeerHandler =
    Arc<dyn Fn(AcpStream) -> BoxFuture<'static, std::io::Result<()>> + Send + Sync>;

/// Where accepted `vulpine/acp/1` sessions are routed on the server side.
#[derive(Clone)]
pub enum AcpTarget {
    /// Spawn a stdio ACP child per accepted session; newline-delimited JSON-RPC frames pass unchanged.
    Command(ChildCommand),
    /// Dispatch each accepted session's stream to an in-process async handler.
    Handler(AcpPeerHandler),
}

impl fmt::Debug for AcpTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcpTarget::Command(cmd) => f.debug_tuple("Command").field(cmd).finish(),
            AcpTarget::Handler(_) => f.write_str("Handler(..)"),
        }
    }
}

/// Configuration for serving `vulpine/acp/1`.
#[derive(Debug, Clone)]
pub struct AcpOptions {
    /// Serve `vulpine/acp/1` at all (off by default).
    pub enabled: bool,
    /// Backend handling accepted streams; `None` refuses streams with [`crate::REFUSED`].
    pub target: Option<AcpTarget>,
    /// Maximum idle window with no frame bytes in either direction before closing cleanly.
    pub idle_timeout: Duration,
    /// Maximum bytes per newline-delimited JSON-RPC frame (excluding `\n`).
    pub max_line: usize,
}

impl Default for AcpOptions {
    fn default() -> Self {
        Self {
            enabled: false,
            target: None,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_line: DEFAULT_MAX_LINE,
        }
    }
}

impl AcpOptions {
    pub fn with_command(command: ChildCommand) -> Self {
        Self {
            enabled: true,
            target: Some(AcpTarget::Command(command)),
            ..Self::default()
        }
    }

    pub fn with_handler(handler: AcpPeerHandler) -> Self {
        Self {
            enabled: true,
            target: Some(AcpTarget::Handler(handler)),
            ..Self::default()
        }
    }

    #[must_use]
    pub fn idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
        self
    }

    #[must_use]
    pub fn max_line(mut self, max_line: usize) -> Self {
        self.max_line = max_line;
        self
    }

    /// Validate that `idle_timeout` and `max_line` are within their bounded limits.
    pub fn check(&self) -> Result<(), OpenError> {
        if !(MIN_IDLE_TIMEOUT..=MAX_IDLE_TIMEOUT).contains(&self.idle_timeout) {
            return Err(open_error("acp", "idle_timeout is outside its bounds"));
        }
        if !(1..=MAX_LINE_CAP).contains(&self.max_line) {
            return Err(open_error("acp", "max_line is outside its cap"));
        }
        Ok(())
    }
}

/// Accepted server-side `vulpine/acp/1` stream passed to [`AcpPeerHandler`].
pub struct AcpStream {
    peer: PeerId,
    send: Box<dyn SendPipe>,
    recv: FrameReader,
    max_line: usize,
    stats: Arc<Counters>,
    finished: bool,
}

impl AcpStream {
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// Read one newline-delimited JSON-RPC payload without mutating its bytes; `None` at clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, AcpError> {
        match self.recv.read_line(self.max_line).await {
            Ok(Some(frame)) => {
                bump(&self.stats.frames_up, 1);
                bump(&self.stats.bytes_up, frame.len() as u64);
                Ok(Some(frame))
            }
            Ok(None) => Ok(None),
            Err(FrameError::TooLarge(_)) => {
                bump(&self.stats.limit, 1);
                Err(AcpError::Limit)
            }
            Err(FrameError::Cut) => Err(AcpError::Protocol("frame cut short")),
            Err(FrameError::Io(detail)) => Err(AcpError::Connect(detail)),
        }
    }

    /// Write one newline-delimited JSON-RPC payload without mutating its bytes.
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<(), AcpError> {
        validate_payload(payload, self.max_line)?;
        write_line(self.send.as_mut(), payload)
            .await
            .map_err(frame_to_acp_error)?;
        bump(&self.stats.frames_down, 1);
        bump(&self.stats.bytes_down, payload.len() as u64);
        Ok(())
    }

    /// Finish the server write half cleanly.
    pub fn finish(&mut self) -> Result<(), AcpError> {
        if !self.finished {
            self.finished = true;
            self.send.finish().map_err(AcpError::Ended)?;
        }
        Ok(())
    }

    /// Split into raw send/recv halves for callers integrating directly with stdio/byte adapters.
    pub fn into_parts(mut self) -> (Box<dyn SendPipe>, FrameReader) {
        self.finished = true;
        let send = std::mem::replace(&mut self.send, Box::new(NullSend));
        let recv = std::mem::replace(&mut self.recv, FrameReader::new(Box::new(NullRecv)));
        (send, recv)
    }
}

impl Drop for AcpStream {
    fn drop(&mut self) {
        if !self.finished {
            let _finished = self.send.finish();
        }
    }
}

struct NullSend;
impl SendPipe for NullSend {
    fn write_all<'a>(&'a mut self, _bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn finish(&mut self) -> Result<(), Ended> {
        Ok(())
    }
    fn reset(&mut self, _code: u32) {}
}

struct NullRecv;
impl RecvPipe for NullRecv {
    fn read<'a>(&'a mut self, _buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(std::future::ready(Ok(None)))
    }
    fn stop(&mut self, _code: u32) {}
}

struct ActivitySend {
    inner: Box<dyn SendPipe>,
    activity: Arc<Notify>,
}

impl SendPipe for ActivitySend {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        let activity = Arc::clone(&self.activity);
        Box::pin(async move {
            let res = self.inner.write_all(bytes).await;
            if res.is_ok() {
                activity.notify_one();
            }
            res
        })
    }

    fn finish(&mut self) -> Result<(), Ended> {
        self.inner.finish()
    }

    fn reset(&mut self, code: u32) {
        self.inner.reset(code);
    }
}

struct ActivityRecv {
    inner: Box<dyn RecvPipe>,
    activity: Arc<Notify>,
}

impl RecvPipe for ActivityRecv {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        let activity = Arc::clone(&self.activity);
        Box::pin(async move {
            let res = self.inner.read(buf).await;
            if matches!(res, Ok(Some(n)) if n > 0) {
                activity.notify_one();
            }
            res
        })
    }

    fn stop(&mut self, code: u32) {
        self.inner.stop(code);
    }
}

/// Server-side `ProtocolHandler` for `vulpine/acp/1`.
#[derive(Clone, Debug)]
pub struct AcpHandler {
    options: Arc<AcpOptions>,
    stats: AcpStats,
}

impl AcpHandler {
    pub fn new(options: AcpOptions) -> Self {
        Self {
            options: Arc::new(options),
            stats: AcpStats::default(),
        }
    }

    pub fn stats(&self) -> AcpStats {
        self.stats.clone()
    }

    /// Serve one `vulpine/acp/1` session on any [`Session`] carrier.
    pub async fn serve(&self, conn: Arc<dyn Session>) {
        if !self.options.enabled {
            bump(&self.stats.0.refused, 1);
            conn.close(crate::REFUSED, b"refused");
            return;
        }
        let Some(target) = &self.options.target else {
            bump(&self.stats.0.refused, 1);
            conn.close(crate::REFUSED, b"refused");
            return;
        };
        let idle = self.options.idle_timeout;
        let max_line = self.options.max_line;
        let pipe = match tokio::time::timeout(idle, conn.accept_bi()).await {
            Ok(Ok(pipe)) => pipe,
            Ok(Err(_)) => {
                conn.close(DONE, b"closed");
                return;
            }
            Err(_) => {
                bump(&self.stats.0.idle, 1);
                conn.close(DONE, b"idle");
                return;
            }
        };
        bump(&self.stats.0.sessions, 1);
        let activity = Arc::new(Notify::new());
        let send: Box<dyn SendPipe> = Box::new(ActivitySend {
            inner: pipe.send,
            activity: Arc::clone(&activity),
        });
        let recv: Box<dyn RecvPipe> = Box::new(ActivityRecv {
            inner: pipe.recv,
            activity: Arc::clone(&activity),
        });

        match target {
            AcpTarget::Command(cmd) => {
                let mut child = match spawn_acp_child(cmd) {
                    Ok(child) => child,
                    Err(_) => {
                        bump(&self.stats.0.refused, 1);
                        let mut send = send;
                        let mut recv = recv;
                        send.reset(crate::REFUSED);
                        recv.stop(crate::REFUSED);
                        conn.close(crate::REFUSED, b"refused");
                        return;
                    }
                };
                let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                    bump(&self.stats.0.refused, 1);
                    let _killed = child.kill().await;
                    conn.close(crate::REFUSED, b"refused");
                    return;
                };
                pump_child(
                    conn.as_ref(),
                    send,
                    FrameReader::new(recv),
                    child,
                    stdin,
                    stdout,
                    &activity,
                    idle,
                    max_line,
                    &self.stats.0,
                )
                .await;
            }
            AcpTarget::Handler(handler) => {
                let stream = AcpStream {
                    peer: conn.peer(),
                    send,
                    recv: FrameReader::new(recv),
                    max_line,
                    stats: Arc::clone(&self.stats.0),
                    finished: false,
                };
                tokio::select! {
                    res = (handler)(stream) => {
                        match res {
                            Ok(()) => {
                                let _closed = tokio::time::timeout(
                                    idle.min(Duration::from_secs(2)),
                                    conn.closed(),
                                )
                                .await;
                                conn.close(DONE, b"done");
                            }
                            Err(_) => {
                                conn.close(DONE, b"ended");
                            }
                        }
                    }
                    () = idle_watch(&activity, idle) => {
                        bump(&self.stats.0.idle, 1);
                        conn.close(DONE, b"idle");
                    }
                }
            }
        }
    }
}

impl ProtocolHandler for AcpHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        self.serve(Arc::new(IrohSession::new(conn))).await;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Done,
    Limit,
    Idle,
}

fn spawn_acp_child(command: &ChildCommand) -> std::io::Result<Child> {
    tokio::process::Command::new(&command.program)
        .args(&command.args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
}

#[allow(clippy::too_many_arguments)]
async fn pump_child(
    conn: &dyn Session,
    mut send: Box<dyn SendPipe>,
    mut recv: FrameReader,
    mut child: Child,
    mut stdin: ChildStdin,
    stdout: ChildStdout,
    activity: &Notify,
    idle: Duration,
    max_line: usize,
    stats: &Counters,
) {
    let up = async {
        loop {
            let line = match recv.read_line(max_line).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    let _closed = stdin.shutdown().await;
                    drop(stdin);
                    return End::Done;
                }
                Err(FrameError::TooLarge(_)) => {
                    bump(&stats.limit, 1);
                    return End::Limit;
                }
                Err(_) => return End::Done,
            };
            bump(&stats.frames_up, 1);
            bump(&stats.bytes_up, line.len() as u64);
            if crate::framing::write_line(&mut stdin, &line).await.is_err()
                || stdin.flush().await.is_err()
            {
                return End::Done;
            }
        }
    };
    let mut stdout = BufReader::new(stdout);
    let down = async {
        loop {
            let line = match read_line(&mut stdout, max_line).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    let _finished = send.finish();
                    return End::Done;
                }
                Err(FrameError::TooLarge(_)) => {
                    bump(&stats.limit, 1);
                    return End::Limit;
                }
                Err(_) => return End::Done,
            };
            if write_line(send.as_mut(), &line).await.is_err() {
                return End::Done;
            }
            bump(&stats.frames_down, 1);
            bump(&stats.bytes_down, line.len() as u64);
        }
    };
    let end = until_done(up, down, activity, idle).await;
    match end {
        End::Idle => {
            bump(&stats.idle, 1);
            conn.close(DONE, b"idle");
        }
        End::Limit => {
            send.reset(LIMIT);
            recv.stop(LIMIT);
            conn.close(LIMIT, b"limit");
        }
        End::Done => {
            let _finished = send.finish();
            let _closed =
                tokio::time::timeout(idle.min(Duration::from_secs(2)), conn.closed()).await;
            conn.close(DONE, b"done");
        }
    }
    if end != End::Done
        || tokio::time::timeout(Duration::from_secs(2), child.wait())
            .await
            .is_err()
    {
        let _killed = child.kill().await;
        let _waited = child.wait().await;
    }
}

async fn idle_watch(activity: &Notify, idle: Duration) {
    loop {
        if tokio::time::timeout(idle, activity.notified())
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn until_done(
    up: impl std::future::Future<Output = End>,
    down: impl std::future::Future<Output = End>,
    activity: &Notify,
    idle: Duration,
) -> End {
    tokio::pin!(up, down);
    let mut up_done = false;
    loop {
        tokio::select! {
            end = &mut up, if !up_done => {
                if end != End::Done {
                    return end;
                }
                up_done = true;
            }
            end = &mut down => return end,
            () = idle_watch(activity, idle) => return End::Idle,
        }
    }
}

/// Dial a paired peer/helper on `vulpine/acp/1` and open one bidirectional QUIC stream.
pub async fn dial_pipe(endpoint: &Endpoint, addr: EndpointAddr) -> Result<Pipe, OpenError> {
    let conn = endpoint
        .connect(addr, ACP_ALPN)
        .await
        .map_err(|err| open_error("connect", err))?;
    let (send, recv) = conn
        .open_bi()
        .await
        .map_err(|err| open_error("open stream", err))?;
    Ok(Pipe { send, recv, conn })
}

/// Client-side `vulpine/acp/1` session carrying newline-delimited JSON-RPC frames over one bidirectional stream.
pub struct AcpSession {
    conn: Arc<dyn Session>,
    send: Box<dyn SendPipe>,
    recv: FrameReader,
    max_line: usize,
    finished: bool,
}

impl fmt::Debug for AcpSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AcpSession")
            .field("max_line", &self.max_line)
            .finish_non_exhaustive()
    }
}

impl AcpSession {
    /// Dial `addr` on `vulpine/acp/1` and open a bidirectional ACP stream with [`DEFAULT_MAX_LINE`].
    pub async fn dial(endpoint: &Endpoint, addr: EndpointAddr) -> Result<Self, AcpError> {
        Self::dial_with_max_line(endpoint, addr, DEFAULT_MAX_LINE).await
    }

    /// Dial `addr` on `vulpine/acp/1` and open a bidirectional ACP stream bounded by `max_line`.
    pub async fn dial_with_max_line(
        endpoint: &Endpoint,
        addr: EndpointAddr,
        max_line: usize,
    ) -> Result<Self, AcpError> {
        let conn = endpoint
            .connect(addr, ACP_ALPN)
            .await
            .map_err(|err| AcpError::Connect(format!("connect: {err}")))?;
        Self::open_with_max_line(Arc::new(IrohSession::new(conn)), max_line).await
    }

    /// Open a bidirectional ACP stream on an existing [`Session`] with [`DEFAULT_MAX_LINE`].
    pub async fn open(conn: Arc<dyn Session>) -> Result<Self, AcpError> {
        Self::open_with_max_line(conn, DEFAULT_MAX_LINE).await
    }

    /// Open a bidirectional ACP stream on an existing [`Session`] bounded by `max_line`.
    pub async fn open_with_max_line(
        conn: Arc<dyn Session>,
        max_line: usize,
    ) -> Result<Self, AcpError> {
        if !(1..=MAX_LINE_CAP).contains(&max_line) {
            return Err(AcpError::Protocol("max_line is outside its cap"));
        }
        let pipe = conn.open_bi().await.map_err(|err| match conn.ended() {
            Some(ended) => AcpError::Ended(ended),
            None => AcpError::Connect(format!("stream: {}", err.detail)),
        })?;
        Ok(Self {
            conn,
            send: pipe.send,
            recv: FrameReader::new(pipe.recv),
            max_line,
            finished: false,
        })
    }

    /// The underlying reach [`Session`].
    pub fn session(&self) -> &Arc<dyn Session> {
        &self.conn
    }

    /// Send one newline-delimited JSON-RPC payload without mutating it.
    pub async fn send_frame(&mut self, payload: &[u8]) -> Result<(), AcpError> {
        validate_payload(payload, self.max_line)?;
        match write_line(self.send.as_mut(), payload).await {
            Ok(()) => Ok(()),
            Err(err) => Err(match self.conn.ended() {
                Some(ended) => AcpError::Ended(ended),
                None => frame_to_acp_error(err),
            }),
        }
    }

    /// Receive one newline-delimited JSON-RPC payload without mutating it; `None` on clean EOF.
    pub async fn recv_frame(&mut self) -> Result<Option<Vec<u8>>, AcpError> {
        match self.recv.read_line(self.max_line).await {
            Ok(Some(frame)) => Ok(Some(frame)),
            Ok(None) => Ok(None),
            Err(FrameError::TooLarge(_)) => Err(AcpError::Limit),
            Err(FrameError::Cut) => Err(AcpError::Protocol("frame cut short")),
            Err(FrameError::Io(detail)) => Err(match self.conn.ended() {
                Some(ended) => AcpError::Ended(ended),
                None => AcpError::Connect(detail),
            }),
        }
    }

    /// Finish the client write half cleanly (signals EOF to the peer without closing receive).
    pub fn finish(&mut self) -> Result<(), AcpError> {
        if !self.finished {
            self.finished = true;
            self.send.finish().map_err(AcpError::Ended)?;
        }
        Ok(())
    }

    /// Close the underlying session with an application close code and reason.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.conn.close(code, reason);
    }

    /// Split into the underlying session and the stream's send/recv halves.
    pub fn into_parts(self) -> (Arc<dyn Session>, Box<dyn SendPipe>, FrameReader) {
        (self.conn, self.send, self.recv)
    }
}

fn validate_payload(payload: &[u8], max_line: usize) -> Result<(), AcpError> {
    if payload.len() > max_line {
        return Err(AcpError::Limit);
    }
    if payload.contains(&b'\n') {
        return Err(AcpError::Protocol("frame contains a newline"));
    }
    Ok(())
}

fn frame_to_acp_error(err: FrameError) -> AcpError {
    match err {
        FrameError::TooLarge(_) => AcpError::Limit,
        FrameError::Cut => AcpError::Protocol("frame cut short"),
        FrameError::Io(detail) => AcpError::Connect(detail),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acp_options_bounds_are_enforced() {
        let ok = AcpOptions::default();
        assert!(!ok.enabled);
        assert_eq!(ok.idle_timeout, DEFAULT_IDLE_TIMEOUT);
        ok.check().unwrap();

        assert!(AcpOptions::default()
            .idle_timeout(Duration::from_millis(1))
            .check()
            .is_err());
        assert!(AcpOptions::default()
            .idle_timeout(MAX_IDLE_TIMEOUT + Duration::from_secs(1))
            .check()
            .is_err());
        assert!(AcpOptions::default().max_line(0).check().is_err());
        assert!(AcpOptions::default()
            .max_line(MAX_LINE_CAP + 1)
            .check()
            .is_err());
    }

    #[test]
    fn payload_validation_rejects_embedded_newline_and_oversize() {
        validate_payload(b"{\"jsonrpc\":\"2.0\",\"id\":1}", 1024).unwrap();
        assert_eq!(
            validate_payload(b"{\"a\":1}\n{\"b\":2}", 1024),
            Err(AcpError::Protocol("frame contains a newline"))
        );
        assert_eq!(validate_payload(b"12345", 4), Err(AcpError::Limit));
    }
}
