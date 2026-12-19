//! The bridge's newest-session-wins rule for one gateway owner.
//!
//! The gateway admits one session per client owner and answers `owner_busy` while that owner is attached. A phone
//! that iOS kills mid-session sends no goodbye: its QUIC connection lives on in the helper until QUIC's idle timeout
//! (30 s), and so does the bridge's WebSocket, so the gateway kept the owner attached and refused every redial from the
//! same phone for about 37 s (a real gateway test measured 37.4 s).
//!
//! The bridge now remembers which session holds which owner, keyed by the paired key that dialled it and the owner id
//! the gateway accepted (`capabilities_accepted.owner.owner_id`). A new session from the SAME key whose hello resumes
//! the SAME owner ends the older session first: the older bridge closes its gateway WebSocket, waits for the gateway
//! to finish that socket, and only then is the new hello forwarded. A different key, or a fresh owner, never ends
//! anything: two devices, or two fresh sessions of one Mac, keep their own owners. Owner ids stay in memory only and
//! are never logged.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reach_core::PeerId;
use serde_json::Value;
use tokio::sync::{watch, Notify};

/// How long a superseding hello waits for the older session's gateway socket to finish before it goes on anyway.
pub const SUPERSEDE_WAIT: Duration = Duration::from_secs(3);
/// How long a superseded session waits for the gateway to finish its socket after the bridge's close.
pub const CLOSE_DRAIN: Duration = Duration::from_secs(2);

/// One live session's handle in the registry.
#[derive(Debug, Clone)]
struct Held {
    session: u64,
    stop: Arc<Notify>,
    ended: watch::Receiver<bool>,
}

/// The owners held by the bridge's live sessions (shared by every session of one [`super::bridge::VoiceHandler`]).
#[derive(Debug, Clone, Default)]
pub struct Owners {
    held: Arc<Mutex<HashMap<(PeerId, String), Held>>>,
    next: Arc<AtomicU64>,
}

/// One session's side of the registry: its id, the stop signal an older-session supersede sends it, and the flag
/// the superseding session waits on.
#[derive(Debug)]
pub struct Seat {
    owners: Owners,
    remote: PeerId,
    session: u64,
    stop: Arc<Notify>,
    ended: watch::Sender<bool>,
    owner: Option<String>,
}

impl Owners {
    /// A seat for a new session from `remote`.
    pub fn seat(&self, remote: PeerId) -> Seat {
        let (ended, _rx) = watch::channel(false);
        Seat {
            owners: self.clone(),
            remote,
            session: self.next.fetch_add(1, Ordering::Relaxed),
            stop: Arc::new(Notify::new()),
            ended,
            owner: None,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<(PeerId, String), Held>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many owners live sessions hold (tests).
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Seat {
    /// Resolves when a newer session of the same key and owner asked this one to end.
    pub fn stopped(&self) -> Arc<Notify> {
        self.stop.clone()
    }

    /// Record the owner the gateway accepted for this session, from a gateway text frame (only a
    /// `capabilities_accepted` counts; any other frame is ignored cheaply).
    pub fn on_gateway_text(&mut self, text: &str) {
        if self.owner.is_some() || !text.contains("capabilities_accepted") {
            return;
        }
        let Ok(frame) = serde_json::from_str::<Value>(text) else {
            return;
        };
        if frame["type"] != "capabilities_accepted" {
            return;
        }
        let Some(owner) = frame["owner"]["owner_id"]
            .as_str()
            .filter(|o| !o.is_empty())
        else {
            return;
        };
        let held = Held {
            session: self.session,
            stop: self.stop.clone(),
            ended: self.ended.subscribe(),
        };
        self.owners
            .lock()
            .insert((self.remote, owner.to_string()), held);
        self.owner = Some(owner.to_string());
    }

    /// When `text` (a client frame) is a hello resuming an owner an older session of the same key still holds: ask
    /// that session to end and wait (at most [`SUPERSEDE_WAIT`]) until its gateway socket is finished. True when an
    /// older session was ended.
    pub async fn supersede(&self, text: &str) -> bool {
        let Some(owner) = resumed_owner(text) else {
            return false;
        };
        let older = {
            let held = self.owners.lock();
            held.get(&(self.remote, owner))
                .filter(|h| h.session != self.session)
                .cloned()
        };
        let Some(mut older) = older else {
            return false;
        };
        // `notify_one` keeps a permit, so a session between two polls of its select still sees it.
        older.stop.notify_one();
        let _ended = tokio::time::timeout(SUPERSEDE_WAIT, older.ended.wait_for(|e| *e)).await;
        true
    }

    /// The session is over: drop its owner from the registry (only if it is still this session's) and wake a
    /// superseding session waiting on it.
    pub fn end(&mut self) {
        if let Some(owner) = self.owner.take() {
            let mut held = self.owners.lock();
            let key = (self.remote, owner);
            if held.get(&key).is_some_and(|h| h.session == self.session) {
                held.remove(&key);
            }
        }
        self.ended.send_replace(true);
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.end();
    }
}

/// The owner id a client hello resumes, if `text` is one.
fn resumed_owner(text: &str) -> Option<String> {
    if !text.contains("\"hello\"") {
        return None;
    }
    let frame = serde_json::from_str::<Value>(text).ok()?;
    if frame["type"] != "hello" || frame["owner"]["mode"] != "resume" {
        return None;
    }
    frame["owner"]["owner_id"]
        .as_str()
        .filter(|o| !o.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
#[path = "voice_owners_tests.rs"]
mod tests;
