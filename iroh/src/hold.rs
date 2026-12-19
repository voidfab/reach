//! The holder, one endpoint for a reach folder's key.
//!
//! A relay keeps one live connection for a key. Every host `open` used to bind an endpoint of its own with
//! the machine's one key, so a second leg took the relay's packets from the first, which went deaf. With
//! `[reach] hold = true` one process, the host's `hold`, owns the key's endpoint and the others ask it for
//! streams over a socket in the reach folder ([`SOCKET`], owner only, in a folder that is the owner's alone).
//!
//! The socket's words, one line each, then bytes:
//!
//! - `open TARGET` (`ws`, `relay`, `quic:SERVICE`, `tcp:SERVICE`). The holder answers `ok ID` once the gateway's
//!   stream is open, and from there the connection carries the stream's bytes both ways. It answers `no moved` when
//!   the paired gateway is no longer the one it bound for, and `no WHY` (iroh's words) when the stream did not open.
//! - `notes ID`, on a second connection the client keeps for the stream's life. The holder writes each
//!   `reach_path` line as the path changes, then `end ok` or `end err WHY`. When this connection closes first the
//!   client is gone, and the holder closes its stream: a killed client leaves nothing open at the gateway.
//!
//! - `voice`, `beat LABEL` and `fetch JSON`: work the holder runs itself on its endpoint, for the
//!   commands that used to bind one. `voice` is a `vulpine/voice/1` session carrying the connection's loopback
//!   WebSocket bytes; `beat` is this machine's presence beacon, for as long as the connection stays open; `fetch`
//!   moves one pack and answers with its receipt. Each has notes as a stream does, and counts as one.
//! - `forwarders`: the holder asks the gateway who may carry this device and answers `ok 0 COUNT KEY...`,
//!   public keys only. `open` under `[reach] hop` takes its own-route stream here too (`hold_hop.rs`).
//!
//! One holder for a folder ([`claim`], a lock on [`LOCK`]). It ends after [`IDLE_END`] with no stream, and at once
//! when the pairing record changes under it. A client that finds no holder gets [`HoldError::NoHolder`] with its
//! input untouched, and binds its own endpoint as before.
//!
//! Each stream still has a connection of its own to the gateway: one endpoint is what ends the fault. Many streams
//! over one connection is a later step.

use std::collections::{HashMap, VecDeque};
use std::fs::{OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use iroh::endpoint::VarInt;
use iroh::{Endpoint, EndpointAddr};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{watch, Notify};

use crate::forward::{carry_target, open_pipe};
use crate::pairing::Role;
use crate::presence::{Beacon, BeaconPlan, GatewayLink, BEAT_INTERVAL, MAX_BEAT_LABEL};
use crate::IrohRoute;

#[path = "hold_client.rs"]
mod client;
pub use client::{beat, fetch, open, open_then, voice, HoldError};
#[path = "hold_hop.rs"]
mod hopping;
pub use hopping::{bind_beside, forwarders, open_within};

/// The holder's socket in the reach folder.
pub const SOCKET: &str = "hold.sock";
/// The file whose lock says a holder is running for this folder.
pub const LOCK: &str = "hold.lock";
/// How long a holder with no stream stays up: a native client waits at most 15 s
/// between dials and its route backs a failed start off 10 s at most, so a client that is still trying asks again
/// inside 25 s; 60 s is that with room. A holder that has ended is started again by the next `open`.
pub const IDLE_END: Duration = Duration::from_secs(60);
/// The longest request or answer line (a fetch names a ticket and a path).
const MAX_LINE: u64 = 8 * 1024;
/// How long a caller has to say what it wants.
const ASK_WAIT: Duration = Duration::from_secs(5);
/// How long a stream's notes are kept after it ends, for a client that asks late.
const END_KEEP: Duration = Duration::from_secs(2);
/// How long a client waits for the stream's last note after its bytes have ended.
const END_WAIT: Duration = Duration::from_secs(1);
const CHUNK: usize = 16 * 1024;
/// How often a fetch says how far it is.
#[cfg(feature = "blobs")]
const PROGRESS_EVERY: Duration = Duration::from_millis(250);

/// Where a client's lines go: a stream's `reach_path`, a voice session's rows.
pub type Report = Arc<dyn Fn(&str) + Send + Sync>;

/// The lock that says this process is the folder's holder. Dropped, another may claim it.
pub struct Held {
    _lock: std::fs::File,
}

/// Claim `dir` for a holder: None when one already runs for it.
pub fn claim(dir: &Path) -> io::Result<Option<Held>> {
    let path = dir.join(LOCK);
    let pre = match std::fs::symlink_metadata(&path) {
        Ok(meta) => {
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "holder lock must be a regular file",
                ));
            }
            Some((meta.dev(), meta.ino()))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => return Err(err),
    };
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || pre.is_some_and(|id| id != (meta.dev(), meta.ino())) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "holder lock must be a regular file",
        ));
    }
    match file.try_lock() {
        Ok(()) => {
            // Which process holds: a number, for a person or a test that has to stop it.
            file.set_len(0)?;
            (&file).write_all(std::process::id().to_string().as_bytes())?;
            Ok(Some(Held { _lock: file }))
        }
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(err)) => Err(err),
    }
}

/// The process that last claimed `dir`. It may have ended: [`claim`] says whether one runs now.
pub fn holder_pid(dir: &Path) -> Option<u32> {
    let path = dir.join(LOCK);
    let lmeta = std::fs::symlink_metadata(&path).ok()?;
    if !lmeta.file_type().is_file() {
        return None;
    }
    let file = std::fs::File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || (meta.dev(), meta.ino()) != (lmeta.dev(), lmeta.ino()) {
        return None;
    }
    let mut text = String::new();
    file.take(32).read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// Why [`serve`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// No stream for the idle time.
    Idle,
    /// The pairing record is no longer the one this holder bound for.
    Moved,
}

/// How many of a stream's lines are kept for a client that reads late.
const LINES_KEPT: usize = 256;

/// What a stream has said: its lines in order (the oldest dropped past [`LINES_KEPT`]), and how it ended.
#[derive(Clone, Default)]
struct Note {
    /// How many lines were dropped from the front.
    base: u64,
    lines: VecDeque<String>,
    end: Option<String>,
}

impl Note {
    fn say(&mut self, line: String) {
        if self.lines.len() == LINES_KEPT {
            self.lines.pop_front();
            self.base += 1;
        }
        self.lines.push_back(line);
    }
}

type Said = watch::Sender<Note>;

struct Entry {
    note: Said,
    gone: Arc<Notify>,
}

/// A stream's notes and the signal that its client has gone, before it has a number.
fn fresh() -> (Said, Arc<Notify>) {
    (watch::channel(Note::default()).0, Arc::new(Notify::new()))
}

/// What a holder runs besides byte streams.
#[derive(Clone)]
pub struct Riders {
    /// The endpoint's hooks, when it was bound with them ([`crate::presence::bind_client`]): a beat reports the
    /// path through them. None: `beat` is refused.
    pub link: Option<GatewayLink>,
    /// How often a beacon beats.
    pub beat: Duration,
}

impl Default for Riders {
    fn default() -> Self {
        Riders {
            link: None,
            beat: BEAT_INTERVAL,
        }
    }
}

/// What a client asks `fetch` with, as one JSON object on its request line.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchAsk {
    /// The pack's ticket.
    pub ticket: String,
    /// Where the pack goes: an absolute path, absent or an empty folder.
    pub into: PathBuf,
    /// The client's `blobs_max_bytes`.
    pub max_bytes: u64,
}

struct Shared {
    /// The reach folder: a fetch keeps its per-pack store under it.
    #[cfg(feature = "blobs")]
    dir: PathBuf,
    endpoint: Endpoint,
    riders: Riders,
    beating: AtomicBool,
    gateway: Box<dyn Fn() -> Option<EndpointAddr> + Send + Sync>,
    first: Option<EndpointAddr>,
    live: AtomicUsize,
    last: Mutex<Instant>,
    next: AtomicU64,
    entries: Mutex<HashMap<u64, Entry>>,
    moved: Notify,
}

/// One stream being served: counted while it lives, and the idle clock starts when it goes.
struct Busy(Arc<Shared>);

impl Busy {
    fn new(shared: &Arc<Shared>) -> Busy {
        shared.live.fetch_add(1, Ordering::SeqCst);
        Busy(Arc::clone(shared))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        *self.0.last.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
        self.0.live.fetch_sub(1, Ordering::SeqCst);
    }
}

fn one_line(text: &str) -> String {
    text.replace(['\n', '\r'], " ")
}

async fn no(write: &mut OwnedWriteHalf, why: &str) {
    let _said = write
        .write_all(format!("no {}\n", one_line(why)).as_bytes())
        .await;
}

/// The stack of a thread that runs a voice session or a fetch: a debug build's codec state does not fit a
/// runtime worker's.
#[cfg(any(feature = "voice", feature = "blobs"))]
const RIDER_STACK: usize = 16 << 20;

/// Run `work` on a thread of its own with a runtime of its own, and hand back what it returns (an error when the
/// thread could not start or ended early). The future it makes need not be `Send`.
#[cfg(any(feature = "voice", feature = "blobs"))]
fn on_thread<T, F, Fut>(work: F) -> tokio::sync::oneshot::Receiver<T>
where
    T: Send + 'static,
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = T>,
{
    let (done, result) = tokio::sync::oneshot::channel();
    let _spawned = std::thread::Builder::new()
        .name("reach-hold-rider".into())
        .stack_size(RIDER_STACK)
        .spawn(move || {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let out = runtime.block_on(work());
            let _sent = done.send(out);
        });
    result
}

/// Serve `dir`'s socket with `endpoint` until nothing has used it for `idle`, or `gateway` (the pairing record, read
/// for every stream) stops answering what it answered at the start.
pub async fn serve(
    dir: &Path,
    held: Held,
    endpoint: Endpoint,
    gateway: impl Fn() -> Option<EndpointAddr> + Send + Sync + 'static,
    idle: Duration,
) -> io::Result<Ended> {
    serve_riders(dir, held, endpoint, Riders::default(), gateway, idle).await
}

/// [`serve`], with what the holder runs besides byte streams.
pub async fn serve_riders(
    dir: &Path,
    held: Held,
    endpoint: Endpoint,
    riders: Riders,
    gateway: impl Fn() -> Option<EndpointAddr> + Send + Sync + 'static,
    idle: Duration,
) -> io::Result<Ended> {
    let path = dir.join(SOCKET);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    let owner_uid = std::fs::metadata(&path)?.uid();
    let slots = Arc::new(tokio::sync::Semaphore::new(64));
    let first = gateway();
    let shared = Arc::new(Shared {
        #[cfg(feature = "blobs")]
        dir: dir.to_path_buf(),
        endpoint,
        riders,
        beating: AtomicBool::new(false),
        gateway: Box::new(gateway),
        first,
        live: AtomicUsize::new(0),
        last: Mutex::new(Instant::now()),
        next: AtomicU64::new(1),
        entries: Mutex::new(HashMap::new()),
        moved: Notify::new(),
    });
    let tick = (idle / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
    let ended = loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    if stream
                        .peer_cred()
                        .ok()
                        .is_none_or(|cred| cred.uid() != owner_uid)
                    {
                        drop(stream);
                        continue;
                    }
                    let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let shared = Arc::clone(&shared);
                    tokio::spawn(async move {
                        let _slot = slot;
                        shared.handle(stream).await;
                    });
                }
            }
            () = shared.moved.notified() => break Ended::Moved,
            () = tokio::time::sleep(tick) => {
                let quiet = shared.last.lock().unwrap_or_else(PoisonError::into_inner).elapsed();
                if shared.live.load(Ordering::SeqCst) == 0 && quiet >= idle {
                    break Ended::Idle;
                }
            }
        }
    };
    drop(listener);
    let _gone = std::fs::remove_file(&path);
    drop(held);
    Ok(ended)
}

impl Shared {
    async fn handle(self: Arc<Self>, stream: UnixStream) {
        let (read, write) = stream.into_split();
        let mut reader = BufReader::new(read);
        let mut line = String::new();
        let asked =
            tokio::time::timeout(ASK_WAIT, (&mut reader).take(MAX_LINE).read_line(&mut line)).await;
        if !matches!(asked, Ok(Ok(n)) if n > 0) {
            return;
        }
        let asked = line.trim_end();
        let (word, rest) = asked.split_once(' ').unwrap_or((asked, ""));
        match word {
            "open" => self.open(rest, reader, write).await,
            "notes" => {
                if let Ok(id) = rest.parse() {
                    self.notes(id, reader, write).await;
                }
            }
            "voice" => self.voice(reader, write).await,
            "beat" => self.beat(rest, reader, write).await,
            "fetch" => self.fetch(rest, reader, write).await,
            "forwarders" => self.forwarders(write).await,
            _ => {}
        }
    }

    /// The paired gateway, when it is still the one this holder bound for. Otherwise the caller is told, and the
    /// holder ends.
    async fn paired(&self, write: &mut OwnedWriteHalf) -> Option<EndpointAddr> {
        match (self.gateway)() {
            Some(gateway) if Some(&gateway) == self.first.as_ref() => Some(gateway),
            _ => {
                let _said = write.write_all(b"no moved\n").await;
                self.moved.notify_one();
                None
            }
        }
    }

    /// Give a stream its number, under which its client asks for its notes.
    fn register(&self, note: &Said, gone: &Arc<Notify>) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id,
                Entry {
                    note: note.clone(),
                    gone: Arc::clone(gone),
                },
            );
        id
    }

    /// Say how a stream ended, and forget it a little later.
    fn leave(self: &Arc<Self>, id: u64, note: &Said, end: String) {
        note.send_modify(|note| note.end = Some(end));
        let shared = Arc::clone(self);
        tokio::spawn(async move {
            tokio::time::sleep(END_KEEP).await;
            shared
                .entries
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&id);
        });
    }

    async fn open(
        self: Arc<Self>,
        target: &str,
        reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
    ) {
        let Some(gateway) = self.paired(&mut write).await else {
            return;
        };
        let _busy = Busy::new(&self);
        let route = IrohRoute::new(self.endpoint.clone(), gateway);
        let (pipe, started) = match open_pipe(&route, target).await {
            Ok(opened) => opened,
            Err(err) => return no(&mut write, &err.to_string()).await,
        };
        let (note, gone) = fresh();
        let id = self.register(&note, &gone);
        let conn = pipe.conn.clone();
        let end = if write
            .write_all(format!("ok {id}\n").as_bytes())
            .await
            .is_ok()
        {
            let said = note.clone();
            let carrying = carry_target(pipe, started, reader, write, move |line: &str| {
                said.send_modify(|note| note.say(line.to_string()));
            });
            tokio::select! {
                carried = carrying => match carried {
                    Ok(()) => "ok".to_string(),
                    Err(err) => format!("err {}", one_line(&err.to_string())),
                },
                // The client is gone: close its stream's connection, which also ends the path watch.
                () = gone.notified() => {
                    conn.close(VarInt::from_u32(0), b"gone");
                    "ok".to_string()
                }
            }
        } else {
            conn.close(VarInt::from_u32(0), b"gone");
            "ok".to_string()
        };
        self.leave(id, &note, end);
    }

    /// `voice`: one loopback WebSocket session carried on `vulpine/voice/1`, as the host's `voice relay` runs
    /// it, on this holder's endpoint. The answer's words after the number are the client's `voice_ready` line;
    /// `no WHY` means there is no voice session, and the client asks for a `ws` stream.
    #[cfg(feature = "voice")]
    async fn voice(self: Arc<Self>, reader: BufReader<OwnedReadHalf>, mut write: OwnedWriteHalf) {
        use crate::voice::client::{relay, Inject, RelayOptions};
        use crate::voice::jitter::Depths;
        use crate::voice::{Hello, Media, VoiceSession};
        use tokio::sync::oneshot;

        let Some(gateway) = self.paired(&mut write).await else {
            return;
        };
        let _busy = Busy::new(&self);
        let (note, gone) = fresh();
        let (ready_tx, ready) = oneshot::channel::<Result<&'static str, String>>();
        let (go_tx, go) = oneshot::channel();
        let (endpoint, said, left) = (self.endpoint.clone(), note.clone(), Arc::clone(&gone));
        let ended = on_thread(move || async move {
            let session = match VoiceSession::dial(&endpoint, gateway, &Hello::default()).await {
                Ok(session) => session,
                Err(err) => {
                    let _told = ready_tx.send(Err(err.to_string()));
                    return None;
                }
            };
            let via = session.path().via;
            let media = match session.accept().media {
                Media::Datagram => "datagram",
                Media::Stream => "stream",
            };
            if ready_tx.send(Ok(media)).is_err() {
                return None;
            }
            // The socket comes over only once the client has been told the session is ready.
            let io = go.await.ok()?;
            let options = RelayOptions {
                depths: Depths::for_via(via),
                inject: Inject::default(),
            };
            let rows = said.clone();
            let carrying = relay(io, session, via, options, move |row: &str| {
                rows.send_modify(|note| note.say(row.to_string()));
            });
            let end = tokio::select! {
                carried = carrying => match carried {
                    Ok(report) => {
                        said.send_modify(|note| note.say(report.voice_media_row()));
                        "ok".to_string()
                    }
                    // The session was accepted and the loopback bytes are consumed: lost, with no fallback.
                    Err(err) => {
                        let lost = format!("voice_media route=iroh via={} mode=lost", via.unwrap_or("none"));
                        said.send_modify(|note| note.say(lost));
                        format!("err {}", one_line(&err.to_string()))
                    }
                },
                () = left.notified() => "ok".to_string(),
            };
            Some(end)
        });
        let media = match ready.await {
            Ok(Ok(media)) => media,
            Ok(Err(why)) => return no(&mut write, &why).await,
            Err(_) => return no(&mut write, "the voice session could not start").await,
        };
        let id = self.register(&note, &gone);
        let told = format!("ok {id} carrier=voice media={media}\n");
        let end = if write.write_all(told.as_bytes()).await.is_ok()
            && go_tx.send(tokio::io::join(reader, write)).is_ok()
        {
            ended
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| "err the voice session stopped".to_string())
        } else {
            "ok".to_string()
        };
        self.leave(id, &note, end);
    }

    #[cfg(not(feature = "voice"))]
    async fn voice(self: Arc<Self>, _reader: BufReader<OwnedReadHalf>, mut write: OwnedWriteHalf) {
        no(&mut write, "this build has no voice codec").await;
    }

    /// `beat LABEL`: this machine's presence beacon, on this holder's endpoint, for as long as the client keeps
    /// its connection open. When the client ends its side, the count of beats goes back as one line.
    async fn beat(
        self: Arc<Self>,
        label: &str,
        mut reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
    ) {
        let Some(link) = self.riders.link.clone() else {
            return no(&mut write, "this holder's endpoint reports no path").await;
        };
        if label.is_empty()
            || label.len() > MAX_BEAT_LABEL
            || label.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}')
            })
        {
            return no(&mut write, "not a label").await;
        }
        let Some(gateway) = self.paired(&mut write).await else {
            return;
        };
        if self.beating.swap(true, Ordering::SeqCst) {
            return no(&mut write, "a beacon already runs for this folder").await;
        }
        let _busy = Busy::new(&self);
        let plan = BeaconPlan {
            gateway,
            label: label.to_string(),
            role: Role::Client,
            interval: self.riders.beat,
        };
        let beacon = match Beacon::spawn(&self.endpoint, link, plan) {
            Ok(beacon) => beacon,
            Err(err) => {
                self.beating.store(false, Ordering::SeqCst);
                return no(&mut write, &err.to_string()).await;
            }
        };
        let (note, gone) = fresh();
        let id = self.register(&note, &gone);
        if write
            .write_all(format!("ok {id}\n").as_bytes())
            .await
            .is_ok()
        {
            let mut sink = [0u8; 64];
            let closed = async { while matches!(reader.read(&mut sink).await, Ok(n) if n > 0) {} };
            tokio::select! {
                () = closed => {}
                () = gone.notified() => {}
            }
        }
        let sent = beacon.sent();
        beacon.shutdown().await;
        self.beating.store(false, Ordering::SeqCst);
        let _told = write.write_all(format!("{sent}\n").as_bytes()).await;
        self.leave(id, &note, "ok".to_string());
    }

    /// `fetch JSON` ([`FetchAsk`]): one pack fetched from the paired gateway on this holder's endpoint, as
    /// the host's `blobs fetch` does. Each `progress DONE TOTAL` goes to the client's notes, and the receipt goes
    /// back as one JSON line. A client that goes away cuts the transfer; what was verified is kept for the next.
    #[cfg(feature = "blobs")]
    async fn fetch(
        self: Arc<Self>,
        ask: &str,
        reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
    ) {
        use crate::blobs::{fetch_progress, FetchPlan, FetchProgress};

        let parsed = serde_json::from_str::<FetchAsk>(ask)
            .ok()
            .filter(|ask| {
                ask.into.is_absolute()
                    && !ask
                        .into
                        .components()
                        .any(|c| matches!(c, std::path::Component::ParentDir))
            })
            .and_then(|ask| {
                Some((
                    ask.ticket.parse::<iroh_blobs::ticket::BlobTicket>().ok()?,
                    ask,
                ))
            });
        let Some((ticket, ask)) = parsed else {
            return no(&mut write, "not a fetch request").await;
        };
        let Some(gateway) = self.paired(&mut write).await else {
            return;
        };
        let _busy = Busy::new(&self);
        let (note, gone) = fresh();
        let id = self.register(&note, &gone);
        if write
            .write_all(format!("ok {id}\n").as_bytes())
            .await
            .is_err()
        {
            return self.leave(id, &note, "ok".to_string());
        }
        let cut = Arc::new(AtomicBool::new(false));
        let (stop, left) = (Arc::clone(&cut), Arc::clone(&gone));
        let watching = tokio::spawn(async move {
            left.notified().await;
            stop.store(true, Ordering::SeqCst);
        });
        let plan = FetchPlan {
            gateway: gateway.id,
            direct: gateway.ip_addrs().copied().collect(),
            state: self.dir.clone(),
            into: ask.into,
            max_bytes: ask.max_bytes,
        };
        let (endpoint, said) = (self.endpoint.clone(), note.clone());
        let fetched = on_thread(move || async move {
            let mut last: Option<Instant> = None;
            let fetched = fetch_progress(&endpoint, &ticket, &plan, |at: &FetchProgress| {
                let done = at.resumed.saturating_add(at.read).min(at.total);
                if last.is_none_or(|t| t.elapsed() >= PROGRESS_EVERY) || done == at.total {
                    last = Some(Instant::now());
                    said.send_modify(|note| note.say(format!("progress {done} {}", at.total)));
                }
                !cut.load(Ordering::SeqCst)
            })
            .await;
            let receipt = fetched.map_err(|err| err.to_string())?;
            serde_json::to_string(&receipt).map_err(|err| err.to_string())
        })
        .await;
        watching.abort();
        // The client's side of the connection stays open until here.
        drop(reader);
        let end = match fetched {
            Ok(Ok(receipt)) => match write.write_all(format!("{receipt}\n").as_bytes()).await {
                Ok(()) => "ok".to_string(),
                Err(_) => "err the receipt could not be sent".to_string(),
            },
            Ok(Err(why)) => format!("err {}", one_line(&why)),
            Err(_) => "err the fetch stopped".to_string(),
        };
        self.leave(id, &note, end);
    }

    #[cfg(not(feature = "blobs"))]
    async fn fetch(
        self: Arc<Self>,
        _ask: &str,
        _reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
    ) {
        no(&mut write, "this build has no blobs").await;
    }

    async fn notes(
        &self,
        id: u64,
        mut reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
    ) {
        let found = self
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .map(|entry| (entry.note.subscribe(), Arc::clone(&entry.gone)));
        let Some((mut notes, gone)) = found else {
            return;
        };
        // The next line to send, counted from the stream's first.
        let mut at = 0u64;
        let mut byte = [0u8; 1];
        loop {
            let (lines, end) = {
                let note = notes.borrow_and_update();
                let skip = usize::try_from(at.saturating_sub(note.base)).unwrap_or(usize::MAX);
                let lines: Vec<String> = note.lines.iter().skip(skip).cloned().collect();
                at = note.base + u64::try_from(note.lines.len()).unwrap_or(u64::MAX);
                (lines, note.end.clone())
            };
            for line in lines {
                if write
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .is_err()
                {
                    gone.notify_one();
                    return;
                }
            }
            if let Some(end) = end {
                let _said = write.write_all(format!("end {end}\n").as_bytes()).await;
                return;
            }
            tokio::select! {
                changed = notes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                read = reader.read(&mut byte) => {
                    if !matches!(read, Ok(n) if n > 0) {
                        gone.notify_one();
                        return;
                    }
                }
            }
        }
    }
}
