//! The client half of the holder: what a host program command says on the folder's
//! socket. Every function answers [`HoldError::NoHolder`] before it has read a byte of the caller's input, so the
//! caller can go on without a holder.

use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::UnixStream;

use super::{FetchAsk, Report, CHUNK, END_WAIT, MAX_LINE, SOCKET};

/// How long a client waits for a stopped beacon's count.
const BEAT_END_WAIT: Duration = Duration::from_secs(5);
/// The longest receipt line a fetch reads (a pack of 4,096 files is well under it).
const MAX_RECEIPT: u64 = 8 << 20;

/// Why a client's stream through the holder did not carry, or stopped.
#[derive(Debug)]
pub enum HoldError {
    /// No holder answered for this folder. Nothing was read from the caller's input.
    NoHolder,
    /// The holder could not open the stream, or refused what was asked (iroh's words, or the holder's).
    Open(String),
    /// The stream ended in failure (the gateway refused or closed it), or the holder went away under it.
    Ended(String),
    /// The caller's own side failed.
    Io(io::Error),
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HoldError::NoHolder => f.write_str("no holder"),
            HoldError::Open(why) | HoldError::Ended(why) => f.write_str(why),
            HoldError::Io(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HoldError {}

/// A task that ends with whoever started it: a caller that drops its future leaves no notes connection behind.
struct Ends<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for Ends<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The stream's notes: each line to `report`, then how it ended (None when the holder said nothing).
async fn notes(path: PathBuf, id: String, report: Report) -> Option<Result<(), String>> {
    let stream = UnixStream::connect(&path).await.ok()?;
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("notes {id}\n").as_bytes())
        .await
        .ok()?;
    let mut lines = BufReader::new(read).lines();
    while let Ok(Some(line)) = lines.next_line().await {
        match line.strip_prefix("end ") {
            Some("ok") => return Some(Ok(())),
            Some(end) => return Some(Err(end.strip_prefix("err ").unwrap_or(end).to_string())),
            None => report(&line),
        }
    }
    // Kept open until here: the holder reads this connection's end as the client going away.
    drop(write);
    None
}

/// The holder's `ok` to one request: the stream's number, the answer's other words, and the connection.
struct Asked {
    id: String,
    rest: String,
    reader: BufReader<OwnedReadHalf>,
    write: OwnedWriteHalf,
    socket: PathBuf,
}

/// Say `request` on `dir`'s socket and read the answer.
async fn ask(dir: &Path, request: &str) -> Result<Asked, HoldError> {
    if u64::try_from(request.len()).unwrap_or(u64::MAX) >= MAX_LINE || request.contains('\n') {
        return Err(HoldError::Open(
            "not a request the holder takes".to_string(),
        ));
    }
    let socket = dir.join(SOCKET);
    let stream = UnixStream::connect(&socket)
        .await
        .map_err(|_| HoldError::NoHolder)?;
    let (read, mut write) = stream.into_split();
    write
        .write_all(format!("{request}\n").as_bytes())
        .await
        .map_err(|_| HoldError::NoHolder)?;
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    let answered = (&mut reader).take(MAX_LINE).read_line(&mut line).await;
    if !matches!(answered, Ok(n) if n > 0) {
        return Err(HoldError::NoHolder);
    }
    match line.trim_end().split_once(' ') {
        Some(("ok", told)) => {
            let (id, rest) = told.split_once(' ').unwrap_or((told, ""));
            Ok(Asked {
                id: id.to_string(),
                rest: rest.to_string(),
                reader,
                write,
                socket,
            })
        }
        Some(("no", "moved")) => Err(HoldError::NoHolder),
        Some(("no", why)) => Err(HoldError::Open(why.to_string())),
        _ => Err(HoldError::NoHolder),
    }
}

/// Carry `input` and `output` over an answered stream, its lines to `report`, until the holder's side ends.
async fn carry<R, W>(
    asked: Asked,
    input: &mut R,
    output: &mut W,
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Asked {
        id,
        mut reader,
        mut write,
        socket,
        ..
    } = asked;
    let mut noted = Ends(tokio::spawn(notes(socket, id, report)));
    let up = async {
        let _copied = tokio::io::copy(input, &mut write).await;
        let _finished = write.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _closed = output.shutdown().await;
                    return Ok(());
                }
                Ok(n) => {
                    output.write_all(&buf[..n]).await?;
                    output.flush().await?;
                }
            }
        }
    };
    tokio::pin!(up, down);
    let mut up_done = false;
    let carried: io::Result<()> = loop {
        tokio::select! {
            () = &mut up, if !up_done => up_done = true,
            carried = &mut down => break carried,
        }
    };
    let said = tokio::time::timeout(END_WAIT, &mut noted.0).await;
    carried.map_err(HoldError::Io)?;
    match said {
        Ok(Ok(Some(Ok(())))) => Ok(()),
        Ok(Ok(Some(Err(why)))) => Err(HoldError::Ended(why)),
        _ => Err(HoldError::Ended("the holder went away".to_string())),
    }
}

/// Carry `input` and `output` over one stream on `target` that `dir`'s holder opens to the paired gateway.
/// [`HoldError::NoHolder`] comes back before anything is read from `input`, so the caller can open its own.
pub async fn open<R, W>(
    dir: &Path,
    target: &str,
    input: &mut R,
    output: &mut W,
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    open_then(dir, target, input, output, || {}, report).await
}

/// [`open`], calling `ready` once the gateway's stream is open and before a byte is carried.
pub async fn open_then<R, W>(
    dir: &Path,
    target: &str,
    input: &mut R,
    output: &mut W,
    ready: impl FnOnce(),
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let asked = ask(dir, &format!("open {target}")).await?;
    ready();
    carry(asked, input, output, report).await
}

/// Say `request`, whose whole answer is one line: the words after `ok ID`.
pub(super) async fn said(dir: &Path, request: &str) -> Result<String, HoldError> {
    Ok(ask(dir, request).await?.rest)
}

/// [`open`], giving the holder `wait` to answer. Past it nothing was read from `input`.
pub(super) async fn open_asked_within<R, W>(
    dir: &Path,
    target: &str,
    wait: Duration,
    input: &mut R,
    output: &mut W,
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let request = format!("open {target}");
    let Ok(asked) = tokio::time::timeout(wait, ask(dir, &request)).await else {
        return Err(HoldError::Open(
            "no answer on this device's own route".to_string(),
        ));
    };
    carry(asked?, input, output, report).await
}

/// Carry one loopback WebSocket session (`input` and `output` are its bytes) over a `vulpine/voice/1` session the
/// holder dials and runs. `ready` hears the session's words (`carrier=voice media=<datagram|stream>`) before a
/// byte is read. [`HoldError::Open`] means there is no voice session and nothing was read: the caller may ask
/// for a `ws` stream. The session's `media_mode` and `voice_media` rows go to `report`.
pub async fn voice<R, W>(
    dir: &Path,
    input: &mut R,
    output: &mut W,
    ready: impl FnOnce(&str),
    report: Report,
) -> Result<(), HoldError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let asked = ask(dir, "voice").await?;
    ready(&asked.rest);
    carry(asked, input, output, report).await
}

/// Beat as `label` from the holder's endpoint until `stop` ends: the beats sent. `started` is called once the
/// holder has taken the beacon. The holder keeps one beacon for a folder.
pub async fn beat(
    dir: &Path,
    label: &str,
    started: impl FnOnce(),
    stop: impl Future<Output = ()>,
) -> Result<u64, HoldError> {
    let Asked {
        mut reader,
        mut write,
        ..
    } = ask(dir, &format!("beat {label}")).await?;
    started();
    let mut line = String::new();
    let stopped = {
        tokio::pin!(stop);
        tokio::select! {
            () = &mut stop => true,
            // The holder says nothing until it is told to stop: anything here is the holder going away.
            _early = reader.read_line(&mut line) => false,
        }
    };
    if stopped {
        let _ended = write.shutdown().await;
        let _read = tokio::time::timeout(BEAT_END_WAIT, reader.read_line(&mut line)).await;
        if let Ok(sent) = line.trim().parse() {
            return Ok(sent);
        }
    }
    Err(HoldError::Ended("the holder went away".to_string()))
}

/// Fetch the pack `want` names through the holder's endpoint: the receipt, as the JSON the holder wrote beside the
/// pack. `progress` hears the bytes done and the pack's size as they move.
pub async fn fetch(
    dir: &Path,
    want: &FetchAsk,
    progress: impl Fn(u64, u64) + Send + Sync + 'static,
) -> Result<String, HoldError> {
    let request = serde_json::to_string(want).map_err(|err| HoldError::Open(err.to_string()))?;
    let Asked {
        id,
        reader,
        write,
        socket,
        ..
    } = ask(dir, &format!("fetch {request}")).await?;
    let report: Report = Arc::new(move |line| {
        let moved = line
            .strip_prefix("progress ")
            .and_then(|rest| rest.split_once(' '))
            .and_then(|(done, total)| Some((done.parse().ok()?, total.parse().ok()?)));
        if let Some((done, total)) = moved {
            progress(done, total);
        }
    });
    let mut noted = Ends(tokio::spawn(notes(socket, id, report)));
    let mut receipt = String::new();
    let read = reader.take(MAX_RECEIPT).read_line(&mut receipt).await;
    let said = tokio::time::timeout(END_WAIT, &mut noted.0).await;
    drop(write);
    if matches!(read, Ok(n) if n > 0) && receipt.ends_with('\n') {
        return Ok(receipt.trim_end().to_string());
    }
    match said {
        Ok(Ok(Some(Err(why)))) => Err(HoldError::Ended(why)),
        _ => Err(HoldError::Ended("the holder went away".to_string())),
    }
}
