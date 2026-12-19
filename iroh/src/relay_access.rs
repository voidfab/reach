//! The fleet relay asks the helper which keys it may relay for.
//!
//! iroh-relay's `http` access mode POSTs once per connecting key to a URL with the key's hex EndpointId in
//! `X-Iroh-Endpoint-Id`, and relays for it only on a `200` whose body is exactly `true`. This module is that URL's
//! answer, served by the helper (`[reach] relay_access_listen`, off by default), so pairing or revoking a device changes
//! what the relay admits at the key's next relay connect, with no list to render and copy by hand.
//!
//! - **Who is admitted:** the helper's own key, and every paired row that is admissible under the helper's attestation
//!   mode, read from the store at each ask. A revoked or unknown key is answered `false`.
//! - **Who may ask:** only the addresses in `[reach] relay_access_from` (the relay host's overlay address). The
//!   overlay authenticates its peers, so the source address is the caller's identity: no bearer secret (a keyless
//!   rule). Any other caller gets `403` and learns nothing.
//! - **Shape:** one HTTP/1.1 request per connection, a head of at most [`MAX_HEAD`] bytes read within [`READ_WAIT`],
//!   then the answer and a close. The body of the relay's POST is empty and is not read.
//! - **The caller is checked before anything is read**: the named callers have [`SLOTS`] slots of their
//!   own, and any other caller only ever takes one of [`REFUSED_SLOTS`] for [`REFUSED_WAIT`] to be told `403`, so idle
//!   connections from elsewhere can never hold the slots the relay's own asks need.
//!
//! Logs carry counts only, never a key or an address.

use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use iroh::EndpointId;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::allowlist::hex_id;
use crate::allowlist_sync::RelayAllowlistSync;
use crate::attest::AttestPolicy;
use crate::pairing::Store;

/// The most bytes of a request head the answerer reads.
pub const MAX_HEAD: usize = 8 * 1024;
/// How long one request may take to arrive.
pub const READ_WAIT: Duration = Duration::from_secs(2);
/// How many asks from the named callers are answered at once.
pub const SLOTS: usize = 128;
/// How many callers that are not named are told `403` at once; past it they are dropped unanswered.
pub const REFUSED_SLOTS: usize = 16;
/// How long a caller that is not named is given to send its head before its `403`.
pub const REFUSED_WAIT: Duration = Duration::from_millis(250);
/// iroh-relay's header naming the connecting key.
const HEADER: &str = "x-iroh-endpoint-id";

/// What the answerer decides with.
#[derive(Debug, Clone)]
pub struct Answerer {
    store: Store,
    /// The helper's whole policy, so a row attested by a key no longer pinned is not carried.
    policy: Arc<AttestPolicy>,
    /// The helper's own key: the relay must carry the gateway too.
    gateway: EndpointId,
    /// Additional pre-paired keys allowed to ride the relay (e.g., relay door).
    also: Arc<Vec<EndpointId>>,
    /// The callers allowed to ask (the relay host's overlay address).
    from: Arc<Vec<IpAddr>>,
    counts: Arc<Counts>,
}

/// Closed counts for the helper's log line.
#[derive(Debug, Default)]
pub struct Counts {
    pub allowed: AtomicU64,
    pub denied: AtomicU64,
    pub refused_callers: AtomicU64,
    pub malformed: AtomicU64,
}

impl Answerer {
    pub fn new(store: Store, policy: AttestPolicy, gateway: EndpointId, from: Vec<IpAddr>) -> Self {
        let canonical = from.into_iter().map(|ip| ip.to_canonical()).collect();
        Answerer {
            store,
            policy: Arc::new(policy),
            gateway,
            also: Arc::new(Vec::new()),
            from: Arc::new(canonical),
            counts: Arc::new(Counts::default()),
        }
    }

    pub fn with_also(mut self, also: Vec<EndpointId>) -> Self {
        self.also = Arc::new(also);
        self
    }

    pub fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }

    /// True when the relay may carry `key`: the helper itself, an explicit `also` key, or a paired row admissible under
    /// the helper's policy (today's pins included). A store that cannot be read answers false (fail closed).
    pub fn allows(&self, key: EndpointId) -> bool {
        if key == self.gateway || self.also.contains(&key) {
            return true;
        }
        matches!(self.store.row_of(key), Ok(Some(row)) if row.admissible_under(&self.policy))
    }

    /// Evaluate one parsed request head from `peer_ip` and return `(status, body)`.
    pub fn evaluate_head(&self, peer_ip: IpAddr, head: Option<&str>) -> (u16, &'static str) {
        let c = &self.counts;
        if !self.from.contains(&peer_ip.to_canonical()) {
            c.refused_callers.fetch_add(1, Ordering::Relaxed);
            return (403, "");
        }
        match head.and_then(asked_key) {
            Some(key) if self.allows(key) => {
                c.allowed.fetch_add(1, Ordering::Relaxed);
                (200, "true")
            }
            Some(_) => {
                c.denied.fetch_add(1, Ordering::Relaxed);
                (200, "false")
            }
            None => {
                c.malformed.fetch_add(1, Ordering::Relaxed);
                (400, "")
            }
        }
    }

    /// Serve `listener` until the task is aborted.
    pub async fn serve(self, listener: TcpListener) {
        let from = Arc::clone(&self.from);
        serve_split(
            listener,
            move |peer: SocketAddr| from.contains(&peer.ip().to_canonical()),
            move |stream, peer| {
                let answerer = self.clone();
                async move { answerer.answer(stream, peer).await }
            },
        )
        .await;
    }

    async fn answer(&self, mut stream: TcpStream, peer: SocketAddr) {
        // The head is read first, whoever asks: a reply over unread bytes would reach the caller as a reset.
        let head = read_head(&mut stream).await;
        let (status, body) = self.evaluate_head(peer.ip(), head.as_deref());
        let reply = format_response(status, body);
        let _sent = stream.write_all(reply.as_bytes()).await;
        let _shut = stream.shutdown().await;
    }
}

/// The request head, up to the blank line; None when it is longer than [`MAX_HEAD`] or the caller hangs up first.
async fn read_head(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&chunk[..n]);
        if let Some(end) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            head.truncate(end);
            return String::from_utf8(head).ok();
        }
        if head.len() > MAX_HEAD {
            return None;
        }
    }
}

fn extract_key_header(head: &str) -> Option<&str> {
    if head.len() > MAX_HEAD {
        return None;
    }
    let mut lines = head.split("\r\n");
    let request = lines.next()?;
    if request.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut parts = request.split(' ');
    let method = parts.next()?;
    let target = parts.next()?;
    let version = parts.next()?;
    if method != "POST"
        || target.is_empty()
        || !matches!(version, "HTTP/1.0" | "HTTP/1.1")
        || parts.next().is_some()
    {
        return None;
    }
    let mut found: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b > 0x20 && b < 0x7f) {
            return None;
        }
        if name.eq_ignore_ascii_case(HEADER) && found.replace(value.trim()).is_some() {
            return None;
        }
    }
    found
}

/// The key a well-formed relay POST asks about.
pub fn asked_key(head: &str) -> Option<EndpointId> {
    extract_key_header(head)?.parse::<EndpointId>().ok()
}

pub fn format_response(status: u16, body: &str) -> String {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        _ => "Forbidden",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Extract and validate `X-Iroh-Endpoint-Id` from raw HTTP/1.x `POST` request head bytes (lowercase hex).
pub fn parse_asked_key(head: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    let candidate = extract_key_header(text)?.to_ascii_lowercase();
    hex_id(&candidate).then_some(candidate)
}

/// Counts-only metrics for [`RelayAccessResponder`] (never carries keys or caller addresses).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccessCounts {
    pub allowed: u64,
    pub denied: u64,
    pub refused_callers: u64,
    pub malformed: u64,
}

/// Live HTTP access responder backed by [`RelayAllowlistSync`].
pub struct RelayAccessResponder {
    sync: Arc<RelayAllowlistSync>,
    allowed_callers: BTreeSet<IpAddr>,
    counts: Mutex<AccessCounts>,
}

impl RelayAccessResponder {
    pub fn new(
        sync: Arc<RelayAllowlistSync>,
        allowed_callers: impl IntoIterator<Item = IpAddr>,
    ) -> Self {
        let callers = allowed_callers
            .into_iter()
            .map(|ip| ip.to_canonical())
            .collect();
        Self {
            sync,
            allowed_callers: callers,
            counts: Mutex::new(AccessCounts::default()),
        }
    }

    pub fn sync(&self) -> &Arc<RelayAllowlistSync> {
        &self.sync
    }

    pub fn counts(&self) -> AccessCounts {
        *self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn evaluate_http_request(&self, peer_ip: IpAddr, raw_head: &[u8]) -> (u16, &'static str) {
        let caller = peer_ip.to_canonical();
        if !self.allowed_callers.contains(&caller) {
            self.counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .refused_callers += 1;
            return (403, "");
        }
        let Some(key) = parse_asked_key(raw_head) else {
            self.counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .malformed += 1;
            return (400, "");
        };
        if self.sync.allows(&key) {
            self.counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .allowed += 1;
            (200, "true")
        } else {
            self.counts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .denied += 1;
            (200, "false")
        }
    }

    pub fn format_http_response(status: u16, body: &str) -> Vec<u8> {
        format_response(status, body).into_bytes()
    }
}

/// Async TCP HTTP server answering iroh-relay's `access.http.url` `POST` checks.
pub struct RelayAccessServer {
    addr: SocketAddr,
    responder: Arc<RelayAccessResponder>,
    task: JoinHandle<()>,
}

impl RelayAccessServer {
    pub async fn bind(
        responder: Arc<RelayAccessResponder>,
        bind_addr: SocketAddr,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let served = Arc::clone(&responder);
        let task = tokio::spawn(async move {
            let callers = Arc::clone(&served);
            serve_split(
                listener,
                move |peer: SocketAddr| callers.allowed_callers.contains(&peer.ip().to_canonical()),
                move |stream, peer| handle_access_conn(Arc::clone(&served), stream, peer),
            )
            .await;
        });
        Ok(Self {
            addr,
            responder,
            task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        match self.addr {
            SocketAddr::V4(v4) => format!("http://{}:{}/", v4.ip(), v4.port()),
            SocketAddr::V6(v6) => format!("http://[{}]:{}/", v6.ip(), v6.port()),
        }
    }

    pub fn counts(&self) -> AccessCounts {
        self.responder.counts()
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

/// Accept on `listener` until it fails, checking each caller with `named` before a byte is read. A
/// named caller takes one of [`SLOTS`] for [`READ_WAIT`]; any other takes one of [`REFUSED_SLOTS`] for
/// [`REFUSED_WAIT`], so it is still told `403` by `answer`, and is dropped unread when those are taken. Callers that
/// are not named never hold a slot a named caller needs.
pub(crate) async fn serve_split<N, A, F>(listener: TcpListener, named: N, answer: A)
where
    N: Fn(SocketAddr) -> bool,
    A: Fn(TcpStream, SocketAddr) -> F,
    F: std::future::Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(tokio::sync::Semaphore::new(SLOTS));
    let refused = Arc::new(tokio::sync::Semaphore::new(REFUSED_SLOTS));
    while let Ok((stream, peer)) = listener.accept().await {
        let (pool, wait) = if named(peer) {
            (&slots, READ_WAIT)
        } else {
            (&refused, REFUSED_WAIT)
        };
        let Ok(slot) = Arc::clone(pool).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let answered = answer(stream, peer);
        tokio::spawn(async move {
            let _answered = tokio::time::timeout(wait, answered).await;
            drop(slot);
        });
    }
}

async fn handle_access_conn(
    responder: Arc<RelayAccessResponder>,
    mut stream: TcpStream,
    peer: SocketAddr,
) {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let mut oversized = false;
    while buf.len() <= MAX_HEAD {
        let Ok(n) = stream.read(&mut chunk).await else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(end);
            break;
        }
        if buf.len() > MAX_HEAD {
            oversized = true;
            break;
        }
    }
    let head = if oversized {
        vec![b'X'; MAX_HEAD + 1]
    } else {
        buf
    };
    let (status, body) = responder.evaluate_http_request(peer.ip(), &head);
    let reply = RelayAccessResponder::format_http_response(status, body);
    let _ = stream.write_all(&reply).await;
    let _ = stream.shutdown().await;
}

#[cfg(test)]
#[path = "relay_access_tests.rs"]
mod tests;
