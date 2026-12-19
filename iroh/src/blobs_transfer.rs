//! The iroh-blobs half of [`crate::blobs`], built only with the `blobs` cargo feature: the
//! provider's store and handler, tickets, and `fetch`. The module doc of `blobs.rs` says what each does.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use iroh::endpoint::{Connection, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, EndpointAddr, EndpointId};
use iroh_blobs::api::remote::GetProgressItem;
use iroh_blobs::format::collection::Collection;
use iroh_blobs::protocol::{ChunkRanges, ChunkRangesExt, GetRequest};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::ticket::BlobTicket;
use iroh_blobs::{BlobFormat, BlobsProtocol, Hash, HashAndFormat};
use n0_future::StreamExt;
use serde::{Deserialize, Serialize};

use super::*;

const MANIFEST_SCHEMA: &str = "vulpine.reach.pack.v1";
const RECEIPT_SCHEMA: &str = "vulpine.reach.blobs-receipt.v1";
const TAG_PREFIX: &str = "vulpine-pack/";

fn io(err: impl std::fmt::Display) -> BlobsError {
    BlobsError::Io(err.to_string())
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    schema: String,
    label: String,
    files: usize,
    bytes: u64,
}

/// One pack folder's regular files, sorted by name, with their sizes. Symlinks and other kinds are refused.
fn walk(root: &Path) -> Result<Vec<(String, PathBuf, u64)>, BlobsError> {
    let mut out = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).map_err(io)? {
            let entry = entry.map_err(io)?;
            let path = entry.path();
            let kind = entry.file_type().map_err(io)?;
            if kind.is_dir() {
                pending.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .ok()
                .and_then(Path::to_str)
                .map(str::to_string)
                .filter(|n| name_ok(n))
                .ok_or_else(|| BlobsError::Refused("a file name that is not plain UTF-8".into()))?;
            if !kind.is_file() {
                return Err(BlobsError::Refused(format!(
                    "{rel}: a pack holds regular files only"
                )));
            }
            if rel == PACK_MANIFEST {
                return Err(BlobsError::Refused(format!("{PACK_MANIFEST} is reserved")));
            }
            let size = entry.metadata().map_err(io)?.len();
            out.push((rel, path, size));
            if out.len() > MAX_FILES {
                return Err(BlobsError::Refused(format!("more than {MAX_FILES} files")));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// What the provider counts (the Admin and the tests): connections that reached the provider past the gate.
#[derive(Debug, Default)]
struct Counts {
    connections: AtomicU64,
}

/// The helper's side: its store and the `vulpine/blobs/1` handler. Cloning shares both.
#[derive(Debug, Clone)]
pub struct Provider {
    store: FsStore,
    max_bytes: u64,
    counts: Arc<Counts>,
}

impl Provider {
    /// Open (or create) the provider's store in `dir` (`<reach state>/blobs/store/`).
    pub async fn open(dir: &Path, max_bytes: u64) -> Result<Provider, BlobsError> {
        std::fs::create_dir_all(dir).map_err(io)?;
        let store = FsStore::load(dir).await.map_err(io)?;
        Ok(Provider {
            store,
            max_bytes,
            counts: Arc::default(),
        })
    }

    /// The provider's store folder under a reach state folder.
    pub fn dir_in(state: &Path) -> PathBuf {
        state.join("blobs").join("store")
    }

    /// The router's handler for [`BLOBS_ALPN`] (the gate has already admitted the key).
    pub fn handler(&self) -> BlobsHandler {
        BlobsHandler {
            inner: BlobsProtocol::new(&self.store, None),
            counts: self.counts.clone(),
        }
    }

    /// Connections the gate let through to the provider since it started.
    pub fn connections(&self) -> u64 {
        self.counts.connections.load(Ordering::Relaxed)
    }

    /// The store, for tests that inspect or damage it.
    pub fn store(&self) -> &FsStore {
        &self.store
    }

    /// Import every regular file under `dir` (copied in, so a later edit of the folder changes nothing served) as
    /// one collection named `label`, with its manifest. Refused over `blobs_max_bytes` or [`MAX_FILES`].
    pub async fn share(&self, dir: &Path, label: &str) -> Result<Shared, BlobsError> {
        if !label_ok(label) {
            return Err(BlobsError::Refused(
                "a pack label is 1-64 of A-Z a-z 0-9 . _ -".into(),
            ));
        }
        // iroh-blobs imports absolute paths only.
        let dir = std::fs::canonicalize(dir).map_err(io)?;
        let files = walk(&dir)?;
        let bytes = files
            .iter()
            .try_fold(0u64, |acc, (_, _, size)| acc.checked_add(*size))
            .ok_or_else(|| BlobsError::Refused("pack byte size overflows".into()))?;
        if bytes > self.max_bytes {
            return Err(BlobsError::Refused(format!(
                "{bytes} bytes is over blobs_max_bytes ({})",
                self.max_bytes
            )));
        }
        let manifest = Manifest {
            schema: MANIFEST_SCHEMA.into(),
            label: label.into(),
            files: files.len(),
            bytes,
        };
        let manifest = serde_json::to_vec(&manifest).map_err(io)?;
        // The manifest travels with the pack, so it counts against the cap too.
        let whole = bytes.saturating_add(manifest.len() as u64);
        if whole > self.max_bytes {
            return Err(BlobsError::Refused(format!(
                "{whole} bytes with the manifest is over blobs_max_bytes ({})",
                self.max_bytes
            )));
        }
        // Temp tags keep each blob alive until the collection's own tag holds them.
        let mut held = Vec::with_capacity(files.len() + 1);
        let mut entries = Vec::with_capacity(files.len() + 1);
        let tag = self
            .store
            .add_bytes(manifest)
            .temp_tag()
            .await
            .map_err(io)?;
        entries.push((PACK_MANIFEST.to_string(), tag.hash()));
        held.push(tag);
        for (name, path, _size) in &files {
            let tag = self.store.add_path(path).temp_tag().await.map_err(io)?;
            entries.push((name.clone(), tag.hash()));
            held.push(tag);
        }
        let root = Collection::from_iter(entries)
            .store(&self.store)
            .await
            .map_err(io)?;
        self.store
            .tags()
            .set(format!("{TAG_PREFIX}{label}"), root.hash_and_format())
            .await
            .map_err(io)?;
        drop(held);
        Ok(Shared {
            label: label.into(),
            root: root.hash().to_hex(),
            files: files.len(),
            bytes,
        })
    }
}

/// [`BlobsProtocol`] behind the gate, counting the connections that reach it.
#[derive(Debug, Clone)]
pub struct BlobsHandler {
    inner: BlobsProtocol,
    counts: Arc<Counts>,
}

impl ProtocolHandler for BlobsHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.counts.connections.fetch_add(1, Ordering::Relaxed);
        self.inner.accept(connection).await
    }

    async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

/// The ticket for a shared pack: its root and the provider's address (`addr`: the helper's id, home relay and, when
/// it has them, private LAN addresses). Printed once, never logged.
pub fn ticket(addr: EndpointAddr, root: &str) -> Result<BlobTicket, BlobsError> {
    let root: Hash = root
        .parse()
        .map_err(|_| BlobsError::Refused("not a root hash".into()))?;
    Ok(BlobTicket::new(addr, root, BlobFormat::HashSeq))
}
/// What [`fetch`] needs besides the ticket.
#[derive(Debug, Clone)]
pub struct FetchPlan {
    /// The client's paired gateway: the only provider a ticket may name.
    pub gateway: EndpointId,
    /// The client's reach state folder (the per-pack store lives under `blobs/fetch/`).
    pub state: PathBuf,
    /// Where the pack goes: absent, or an empty folder.
    pub into: PathBuf,
    /// `blobs_max_bytes` on this machine.
    pub max_bytes: u64,
    /// The paired gateway's saved direct addresses (`gateway.json`'s `direct`), dialed with the ticket's
    /// own, so a ticket minted before the helper knew its LAN addresses still reaches it directly.
    pub direct: Vec<std::net::SocketAddr>,
}

/// The address a fetch dials: the ticket's, plus the saved direct addresses; and the direct list in dial order
/// (`gateway.json`'s first, then the ticket's), which the path receipt's `hint` counts in.
fn dial_addr(ticket: &BlobTicket, plan: &FetchPlan) -> (EndpointAddr, Vec<std::net::SocketAddr>) {
    let mut addr = ticket.addr().clone();
    let mut order: Vec<std::net::SocketAddr> = Vec::new();
    for one in plan.direct.iter().chain(ticket.addr().ip_addrs()) {
        if !order.contains(one) {
            order.push(*one);
        }
        addr = addr.with_ip_addr(*one);
    }
    (addr, order)
}

fn closed_or(err: &impl std::fmt::Display, conn: Option<&Connection>) -> BlobsError {
    if let Some(iroh::endpoint::ConnectionError::ApplicationClosed(close)) =
        conn.and_then(Connection::close_reason)
    {
        if let Ok(code) = u32::try_from(close.error_code.into_inner()) {
            if code != FETCH_DONE {
                return BlobsError::Closed(code);
            }
        }
    }
    BlobsError::Transfer(err.to_string())
}

async fn first_size(store: &FsStore, hash: Hash) -> Option<u64> {
    let stream = store.blobs().observe(hash).stream().await.ok()?;
    let mut stream = std::pin::pin!(stream);
    stream.next().await?.validated_size()
}

/// Where a fetch is, for a progress bar: payload bytes read by this fetch, of the pack's proven size, with what
/// was already verified in the per-pack store when it began (a resumed transfer).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchProgress {
    pub read: u64,
    pub total: u64,
    pub resumed: u64,
}

/// Fetch the pack `ticket` names from the paired gateway into `plan.into`, verify it and write its receipt.
/// `keep_going` sees the payload bytes read so far and may cut the transfer by answering false (the connection closes;
/// the next fetch resumes from the verified chunks).
pub async fn fetch(
    endpoint: &Endpoint,
    ticket: &BlobTicket,
    plan: &FetchPlan,
    mut keep_going: impl FnMut(u64) -> bool,
) -> Result<Receipt, BlobsError> {
    fetch_progress(endpoint, ticket, plan, |p| keep_going(p.read)).await
}

/// [`fetch`], with the pack's proven size and the resumed bytes beside the bytes read (the progress lines).
pub async fn fetch_progress(
    endpoint: &Endpoint,
    ticket: &BlobTicket,
    plan: &FetchPlan,
    mut keep_going: impl FnMut(&FetchProgress) -> bool,
) -> Result<Receipt, BlobsError> {
    if ticket.format() != BlobFormat::HashSeq {
        return Err(BlobsError::Refused("not a pack ticket".into()));
    }
    if ticket.addr().id != plan.gateway {
        return Err(BlobsError::Refused(
            "the ticket's provider is not this machine's paired gateway".into(),
        ));
    }
    // iroh-blobs exports to absolute paths only.
    let into = &std::path::absolute(&plan.into).map_err(io)?;
    if let Ok(meta) = std::fs::symlink_metadata(into) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(BlobsError::Refused(
                "destination must be a regular directory".into(),
            ));
        }
    }
    if std::fs::read_dir(into).is_ok_and(|mut d| d.next().is_some()) {
        return Err(BlobsError::Refused(format!(
            "{} is not empty",
            into.display()
        )));
    }
    let started = Instant::now();
    let root = ticket.hash();
    let work = plan.state.join("blobs").join("fetch").join(root.to_hex());
    std::fs::create_dir_all(&work).map_err(io)?;
    let store = FsStore::load(&work).await.map_err(io)?;
    let moved = transfer(&store, endpoint, ticket, plan, into, &mut keep_going).await;
    // Always shut the store down (redb holds a file lock) so a resumed fetch can reopen it.
    let _stopped = store.shutdown().await;
    drop(store);
    let Moved {
        label,
        files,
        bytes,
        transferred_bytes,
        resumed_bytes,
        path,
    } = moved?;
    let _removed = std::fs::remove_dir_all(&work);
    let receipt = Receipt {
        schema: RECEIPT_SCHEMA.into(),
        label,
        root: root.to_hex(),
        files,
        bytes,
        seconds: (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0,
        transferred_bytes,
        resumed_bytes,
        path: Some(path),
    };
    let text = serde_json::to_string_pretty(&receipt).map_err(io)?;
    let rpath = receipt_path(into);
    if std::fs::symlink_metadata(&rpath).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(BlobsError::Refused(
            "receipt destination must not be a symlink".into(),
        ));
    }
    std::fs::write(rpath, text + "\n").map_err(io)?;
    Ok(receipt)
}

/// What one transfer moved, for the receipt.
struct Moved {
    label: String,
    files: Vec<ReceiptFile>,
    bytes: u64,
    transferred_bytes: u64,
    resumed_bytes: u64,
    path: crate::blobs::PathReceipt,
}

/// The size probe, the transfer and the export, on an open per-pack store.
async fn transfer(
    store: &FsStore,
    endpoint: &Endpoint,
    ticket: &BlobTicket,
    plan: &FetchPlan,
    into: &Path,
    keep_going: &mut impl FnMut(&FetchProgress) -> bool,
) -> Result<Moved, BlobsError> {
    let root = ticket.hash();
    let content = HashAndFormat::hash_seq(root);
    let resumed_bytes = store
        .remote()
        .local(content)
        .await
        .map_err(io)?
        .local_bytes();
    let (addr, dialed) = dial_addr(ticket, plan);
    let conn = endpoint
        .connect(addr, BLOBS_ALPN)
        .await
        .map_err(|err| match &err {
            iroh::endpoint::ConnectError::Connection {
                source: iroh::endpoint::ConnectionError::ApplicationClosed(close),
                ..
            } => u32::try_from(close.error_code.into_inner()).map_or_else(
                |_| BlobsError::Transfer(err.to_string()),
                BlobsError::Closed,
            ),
            _ => BlobsError::Transfer(err.to_string()),
        })?;
    let watch = super::path::PathWatch::start(&conn, dialed);
    // Phase 1: the collection, its names and one size proof per file, before any payload.
    let sizes = GetRequest::builder()
        .root(ChunkRanges::all())
        .child(0, ChunkRanges::all())
        .next(ChunkRanges::last_chunk())
        .build_open(root);
    let probe = store
        .remote()
        .execute_get(conn.clone(), sizes)
        .await
        .map_err(|err| closed_or(&err, Some(&conn)))?;
    let collection = Collection::load(root, &**store)
        .await
        .map_err(|err| BlobsError::Verify(err.to_string()))?;
    let mut listed = Vec::new();
    let mut seen_names = std::collections::HashSet::new();
    let mut manifest = None;
    for (name, hash) in collection.iter() {
        if name == PACK_MANIFEST {
            if manifest.is_some() {
                conn.close(VarInt::from_u32(FETCH_DONE), b"dup");
                return Err(BlobsError::Refused("duplicate pack manifest".into()));
            }
            // Bounded from its proven size, before a byte of it is fetched or read.
            let size = first_size(store, *hash).await.ok_or_else(|| {
                BlobsError::Verify("the pack's manifest: its size is not proven".into())
            })?;
            if size > MAX_MANIFEST {
                conn.close(VarInt::from_u32(FETCH_DONE), b"cap");
                return Err(BlobsError::Refused(format!(
                    "the pack's manifest is {size} bytes, over {MAX_MANIFEST}"
                )));
            }
            manifest = Some((*hash, size));
            continue;
        }
        if !name_ok(name) {
            return Err(BlobsError::Refused(
                "the pack names a file outside its folder".into(),
            ));
        }
        if !seen_names.insert(name.as_str()) {
            conn.close(VarInt::from_u32(FETCH_DONE), b"dup");
            return Err(BlobsError::Refused(format!("duplicate file {name}")));
        }
        let size = first_size(store, *hash)
            .await
            .ok_or_else(|| BlobsError::Verify(format!("{name}: its size is not proven")))?;
        listed.push((name.clone(), *hash, size));
    }
    let (manifest, manifest_bytes) =
        manifest.ok_or_else(|| BlobsError::Refused("not a vulpine pack".into()))?;
    if listed.len() > MAX_FILES {
        return Err(BlobsError::Refused(format!("more than {MAX_FILES} files")));
    }
    let bytes = listed
        .iter()
        .try_fold(0u64, |acc, (_, _, size)| acc.checked_add(*size))
        .ok_or_else(|| {
            conn.close(VarInt::from_u32(FETCH_DONE), b"cap");
            BlobsError::Refused("pack byte size overflows".into())
        })?;
    // The manifest counts against the cap with the files; `bytes`, the pack's own, does not hold it.
    let whole = bytes.checked_add(manifest_bytes).ok_or_else(|| {
        conn.close(VarInt::from_u32(FETCH_DONE), b"cap");
        BlobsError::Refused("pack byte size overflows".into())
    })?;
    if whole > plan.max_bytes {
        conn.close(VarInt::from_u32(FETCH_DONE), b"cap");
        return Err(BlobsError::Refused(format!(
            "{whole} bytes is over blobs_max_bytes ({})",
            plan.max_bytes
        )));
    }
    // Phase 2: everything still missing; the store writes only verified chunks.
    let mut progress = std::pin::pin!(store.remote().fetch(conn.clone(), content).stream());
    let stats = loop {
        match progress.next().await {
            Some(GetProgressItem::Progress(read)) => {
                let at = FetchProgress {
                    read,
                    total: bytes,
                    resumed: resumed_bytes,
                };
                if !keep_going(&at) {
                    // Dropping the transfer keeps every chunk already verified and written.
                    conn.close(VarInt::from_u32(FETCH_DONE), b"cut");
                    return Err(BlobsError::Transfer(format!("cut after {read} bytes")));
                }
            }
            Some(GetProgressItem::Done(stats)) => break stats,
            Some(GetProgressItem::Error(err)) => return Err(closed_or(&err, Some(&conn))),
            None => {
                return Err(BlobsError::Transfer(
                    "the transfer ended without a result".into(),
                ))
            }
        }
    };
    let path = watch.finish(&conn);
    conn.close(VarInt::from_u32(FETCH_DONE), b"done");
    let label = store
        .get_bytes(manifest)
        .await
        .ok()
        .and_then(|b| serde_json::from_slice::<Manifest>(&b).ok())
        .filter(|m| m.schema == MANIFEST_SCHEMA && label_ok(&m.label))
        .ok_or_else(|| BlobsError::Verify("the pack's manifest is unreadable".into()))?
        .label;
    let files = export(store, &listed, into).await?;
    Ok(Moved {
        label,
        files,
        bytes,
        transferred_bytes: probe.payload_bytes_read + stats.payload_bytes_read,
        resumed_bytes,
        path,
    })
}

/// Export each file into a staging folder beside `into`, re-hash it with BLAKE3 against the collection, then rename
/// the folder into place. A mismatch leaves nothing at `into`.
async fn export(
    store: &FsStore,
    listed: &[(String, Hash, u64)],
    into: &Path,
) -> Result<Vec<ReceiptFile>, BlobsError> {
    let name = into
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| BlobsError::Refused("--into names no folder".into()))?;
    let staging = into.with_file_name(format!(".{name}.blobs-partial"));
    let _stale = std::fs::remove_dir_all(&staging);
    let mut out = Vec::with_capacity(listed.len());
    for (file, hash, size) in listed {
        let target = staging.join(file);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        store.blobs().export(*hash, &target).await.map_err(io)?;
        let mut hasher = blake3::Hasher::new();
        let mut reader = std::fs::File::open(&target).map_err(io)?;
        std::io::copy(&mut reader, &mut hasher).map_err(io)?;
        if hasher.finalize().as_bytes() != hash.as_bytes() {
            let _gone = std::fs::remove_dir_all(&staging);
            return Err(BlobsError::Verify(format!(
                "{file}: its bytes do not match the pack"
            )));
        }
        out.push(ReceiptFile {
            name: file.clone(),
            bytes: *size,
            blake3: hash.to_hex(),
        });
    }
    std::fs::create_dir_all(&staging).map_err(io)?;
    // An empty target folder (checked by the caller) gives way to the verified one.
    let _empty = std::fs::remove_dir(into);
    std::fs::rename(&staging, into).map_err(io)?;
    Ok(out)
}
