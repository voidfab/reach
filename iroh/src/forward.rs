//! Ssh, or any TCP service in the helper's allow-list, over a paired
//! iroh link — the client half.
//!
//! The helper serves `vulpine/tcp/1` with a [`crate::Bridge`] over its fixed, loopback-only allow-list (`[reach]
//! helper_tcp`, `ssh` -> 127.0.0.1:22 first). A client opens one QUIC bidirectional stream per TCP connection; the
//! stream's first bytes name the service exactly as on `vulpine/quic/1` (one length byte, then the name), and the helper
//! resets the stream with [`crate::REFUSED`] for a name outside its list before it dials anything. The helper's accept
//! rule
//! runs first: an unpaired key is closed at the handshake before a byte of this protocol is read.
//!
//! - [`proxy`] carries one connection between a reader and a writer: the binary hands it stdin and stdout, so
//!   `ssh -o ProxyCommand='<host program> proxy ssh' gateway` works. Only the service's bytes reach the writer; every
//!   message goes to stderr.
//! - [`serve_forward`] listens on a loopback port and gives each accepted connection its own stream.
//! - [`open_target`] (the relay's `iroh` route): one stream on `ws`, `relay`, `quic:SERVICE` or
//!   `tcp:SERVICE` carried between a reader and a writer, with a `reach_path via=<relay|direct> rtt_ms=<n>
//!   [punch_ms=<n>]` line for the path at open and at every switch (the words `vulpine-relay`'s command routes read
//!   from a child's stderr).

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::endpoint::{ReadError, RecvStream, VarInt};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::{path_report, IrohRoute, OpenError, PathReport, Pipe, Proto, REFUSED};

/// How often [`open_target`] looks at the connection's selected path.
const PATH_EVERY: Duration = Duration::from_secs(2);
/// A round-trip change that earns a new `reach_path` line without a switch.
const RTT_STEP_MS: u64 = 10;

/// How much one read of the stream may carry before it is written out.
const CHUNK: usize = 16 * 1024;

/// Why a forwarded connection ended in failure.
#[derive(Debug)]
pub enum ForwardError {
    /// The stream could not be opened (dial, or a service name that is not a name).
    Open(OpenError),
    /// The helper refused the service: it is not in the helper's allow-list.
    Refused,
    /// The connection closed under the stream (an unpaired or revoked key, or the helper stopped). iroh's words only.
    Closed(String),
    /// The local side failed (the writer closed, a read error).
    Io(std::io::Error),
}

impl fmt::Display for ForwardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ForwardError::Open(err) => write!(f, "{err}"),
            ForwardError::Refused => {
                write!(f, "the gateway refused the service (not in its allow-list)")
            }
            ForwardError::Closed(why) => write!(f, "the gateway closed the connection: {why}"),
            ForwardError::Io(err) => write!(f, "local side: {err}"),
        }
    }
}

impl std::error::Error for ForwardError {}

/// Carry one connection to the gateway's `service` over `vulpine/tcp/1`: `input`'s bytes go up, the service's bytes
/// come down to `output`. Returns when the service side ends (its FIN, a reset, or the connection closing); the end of
/// `input` only finishes the upward half, so a server that answers after the client's EOF is still read to its end.
pub async fn proxy<R, W>(
    route: &IrohRoute,
    service: &str,
    input: R,
    output: W,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let pipe = route
        .open_named(Proto::Tcp, service)
        .await
        .map_err(ForwardError::Open)?;
    carry(pipe, input, output).await
}

/// Carry one open pipe between a reader and a writer, as [`proxy`] does (the host's `delegate` hands it the
/// pipe its one delegated connection opened).
pub async fn carry<R, W>(pipe: Pipe, mut input: R, mut output: W) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Pipe {
        mut send,
        mut recv,
        conn,
    } = pipe;
    let up = async {
        // A failed upward copy (the stream stopped by a refusal, a local read error) only ends this half: the
        // downward half reads why and reports it.
        let _copied = tokio::io::copy(&mut input, &mut send).await;
        let _finished = send.finish();
    };
    let down = copy_down(&mut recv, &mut output);
    tokio::pin!(up, down);
    let mut up_done = false;
    let ended = loop {
        tokio::select! {
            () = &mut up, if !up_done => up_done = true,
            ended = &mut down => break ended,
        }
    };
    // The stream rides this connection; it may close now that the service side has ended.
    drop(conn);
    ended
}

/// Read the stream to its end, writing each chunk out at once (an interactive ssh session cannot wait for a buffer).
async fn copy_down<W: AsyncWrite + Unpin>(
    recv: &mut RecvStream,
    output: &mut W,
) -> Result<(), ForwardError> {
    let mut buf = vec![0u8; CHUNK];
    loop {
        match recv.read(&mut buf).await {
            Ok(Some(n)) => {
                output
                    .write_all(&buf[..n])
                    .await
                    .map_err(ForwardError::Io)?;
                output.flush().await.map_err(ForwardError::Io)?;
            }
            Ok(None) => {
                output.shutdown().await.map_err(ForwardError::Io)?;
                return Ok(());
            }
            Err(ReadError::Reset(code)) if code == VarInt::from_u32(REFUSED) => {
                return Err(ForwardError::Refused)
            }
            // ConnectionLost carries the close (unpaired, revoked, the helper stopping) in iroh's words.
            Err(err) => return Err(ForwardError::Closed(err.to_string())),
        }
    }
}

/// The `reach_path` line for `path` (`punch_ms`: dial to the first selected direct path, once there was one).
pub fn reach_path_line(path: &PathReport, punch_ms: Option<u64>) -> String {
    reach_core::path::line(&PathReport {
        punch_ms,
        ..path.clone()
    })
}

/// Open one stream on `target` (`ws`, `relay`, `quic:SERVICE`, `tcp:SERVICE`) and carry it between `input` and
/// `output` as [`carry`] does, calling `report` with a `reach_path` line once the connection has a selected path and
/// again whenever the path switches (relay to direct and back) or its round trip moves by 10 ms or more.
pub async fn open_target<R, W>(
    route: &IrohRoute,
    target: &str,
    input: R,
    output: W,
    report: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (pipe, started) = open_pipe(route, target).await?;
    carry_target(pipe, started, input, output, report).await
}

/// The first half of [`open_target`]: one stream on `target`, and when its dial began. Nothing is read from the
/// caller yet, so a caller with another route to try (a forwarder) loses no input when this fails.
pub async fn open_pipe(route: &IrohRoute, target: &str) -> Result<(Pipe, Instant), ForwardError> {
    let req = reach_core::service::parse_client_request(target)
        .map_err(|err| ForwardError::Open(OpenError::new(crate::ROUTE_KIND, err.to_string())))?;
    let started = Instant::now();
    let opened = match (&req.wire_service, req.proto) {
        (Some(service), Proto::Quic | Proto::Tcp) => route.open_named(req.proto, service).await,
        _ => route.open(req.proto).await,
    };
    Ok((opened.map_err(ForwardError::Open)?, started))
}

/// The second half of [`open_target`]: carry `pipe` between `input` and `output`, reporting its path.
pub async fn carry_target<R, W>(
    pipe: Pipe,
    started: Instant,
    input: R,
    output: W,
    report: impl Fn(&str) + Send + Sync + 'static,
) -> Result<(), ForwardError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let conn = pipe.conn.clone();
    let punch_now = |via: Option<&str>| {
        (via == Some("direct"))
            .then(|| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX))
    };
    // The path at open is said before a byte is carried; the watch reports what changes after.
    let first = path_report(&conn);
    let mut punch = punch_now(first.via);
    let mut said = None;
    if first.via.is_some() {
        report(&reach_path_line(&first, punch));
        said = Some(first);
    }
    let watch = tokio::spawn(async move {
        loop {
            let path = path_report(&conn);
            if path.via == Some("direct") && punch.is_none() {
                punch = Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
            }
            let moved = match &said {
                None => path.via.is_some(),
                Some(before) => {
                    before.via != path.via
                        || before
                            .rtt_ms
                            .unwrap_or(0)
                            .abs_diff(path.rtt_ms.unwrap_or(0))
                            >= RTT_STEP_MS
                }
            };
            if moved && path.via.is_some() {
                report(&reach_path_line(&path, punch));
                said = Some(path);
            }
            tokio::select! {
                () = tokio::time::sleep(PATH_EVERY) => {}
                _closed = conn.closed() => break,
            }
        }
    });
    let carried = carry(pipe, input, output).await;
    watch.abort();
    carried
}

/// Accept connections on `listener` forever, carrying each to the gateway's `service` on its own stream. A connection
/// that fails ends alone (its error goes to stderr, iroh's words only); the listener goes on.
pub async fn serve_forward(
    route: Arc<IrohRoute>,
    service: String,
    listener: TcpListener,
) -> std::io::Result<()> {
    let service: Arc<str> = service.into();
    loop {
        let (tcp, _peer) = listener.accept().await?;
        let route = Arc::clone(&route);
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            let _nodelay = tcp.set_nodelay(true);
            let (read, write) = tcp.into_split();
            if let Err(err) = proxy(&route, &service, read, write).await {
                eprintln!("vulpine-reach: forward {service}: {err}");
            }
        });
    }
}

/// The `--listen` address of `forward`: an address and port on loopback only, so the forward never opens the gateway's
/// ssh to the client's LAN.
pub fn listen_addr(text: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = text
        .trim()
        .parse()
        .map_err(|_| format!("--listen {text:?} is not an address and port (127.0.0.1:2222)"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "--listen {text:?}: forward listens on loopback only (127.0.0.1 or [::1])"
        ));
    }
    Ok(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_listens_on_loopback_only() {
        assert_eq!(
            listen_addr("127.0.0.1:2222").unwrap(),
            "127.0.0.1:2222".parse().unwrap()
        );
        assert!(listen_addr("[::1]:2222").is_ok());
        assert!(listen_addr("0.0.0.0:2222")
            .unwrap_err()
            .contains("loopback"));
        assert!(listen_addr("192.0.2.9:2222").is_err());
        assert!(listen_addr("2222").is_err());
    }

    #[test]
    fn the_path_line_is_the_words_the_relay_reads() {
        let path = PathReport {
            via: Some("direct"),
            rtt_ms: Some(41),
            punch_ms: None,
        };
        assert_eq!(
            reach_path_line(&path, Some(900)),
            "reach_path via=direct rtt_ms=41 punch_ms=900"
        );
        let relayed = PathReport {
            via: Some("relay"),
            rtt_ms: Some(96),
            punch_ms: None,
        };
        assert_eq!(
            reach_path_line(&relayed, None),
            "reach_path via=relay rtt_ms=96"
        );
    }

    #[test]
    fn a_refusal_says_so_without_a_key() {
        let text = ForwardError::Refused.to_string();
        assert!(text.contains("allow-list"), "{text}");
    }
}
