//! The helper's MCP lease (a session rolls over past an hour). A lease
//! is one agent session on the gateway host: one connector child and its stdio, carried by one connection at a time. A
//! connection is "attached" to the lease; a rollover attaches a new connection (a new delegated key) and lets the old
//! one go, so the child, and every ask bound to the lease, outlive the hour a delegated connection may live.
//!
//! - **The resume secret.** Every accept hands the shim a fresh 16-byte secret (base64url, memory only on both
//!   sides). The helper keeps only its BLAKE3 hash, bound to the lease. A hello carrying it is honored once, within
//!   its window (until the connection it was minted on reaches its live cap, `not_after` + `delegate_max_live`, and
//!   only while the lease is live), and only from the same signer, kind and project tag. A second use, or a use from
//!   another binding, burns the lease: its live connection is closed `REVOKED`, the child is stopped, and the hello is
//!   refused `resume`.
//! - **The move.** The new accept is written first, then the lease's writer swaps to the new stream (the old stream is
//!   finished), and the old connection keeps delivering what the shim had already sent until it finishes its side or
//!   [`ROLL_DRAIN`] passes; it is then closed plainly (`DONE`, "rolled"). The caps follow the lease to the new
//!   connection ([`crate::helper::Gate::move_mcp_lease`]).
//! - **The end.** The child's stdout ending ends the lease (`Done`); a frame over the cap (`LIMIT`), no frame either
//!   way for [`crate::mcp::IDLE`], a lost connection, or a burned secret (`REVOKED`) end it too, and the child is
//!   stopped.
//!
//! Nothing here logs a secret, a lease id, a key or a frame's bytes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use iroh::EndpointId;
use reach_core::frame::FrameReader;
use reach_core::session::{SendPipe, Session};
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{watch, Notify};

use crate::framing::{read_line, write_line, FrameError};
use crate::helper::REVOKED;
use crate::mcp::{
    b64url, bump, read_frame, unb64url, write_frame, Counters, Framing, DONE, IDLE, LIMIT,
};

/// A resume secret's length in bytes (22 base64url characters).
pub const RESUME_LEN: usize = 16;
/// How long before its live cap the shim rolls a session over (five minutes).
pub const ROLL_LEAD_SECS: u64 = 300;
/// How long a rolled-away connection may still deliver what the shim had sent before it is closed.
pub const ROLL_DRAIN: Duration = Duration::from_secs(2);

/// When the shim should roll a session whose connection is closed at `live_until`: [`ROLL_LEAD_SECS`] before it, or
/// halfway there when the whole life is shorter than twice the lead.
pub fn roll_in(live_until: u64, now: u64) -> u64 {
    let remaining = live_until.saturating_sub(now);
    if remaining > 2 * ROLL_LEAD_SECS {
        remaining - ROLL_LEAD_SECS
    } else {
        remaining / 2
    }
}

/// How a lease ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeaseEnd {
    /// The child's stdout ended (the host closed its side, or the connector exited).
    Done,
    /// A frame over `max_frame`.
    Limit,
    /// No frame either way for [`IDLE`].
    Idle,
    /// The live connection was lost (closed, expired, revoked from the ledger).
    Lost,
    /// A resume secret was reused or presented from another binding.
    Revoked,
}

impl LeaseEnd {
    fn close(self) -> (u32, &'static [u8]) {
        match self {
            LeaseEnd::Done => (DONE, b"done"),
            LeaseEnd::Limit => (LIMIT, b"limit"),
            LeaseEnd::Idle => (DONE, b"idle"),
            LeaseEnd::Lost => (DONE, b"lost"),
            LeaseEnd::Revoked => (REVOKED, b"revoked"),
        }
    }
}

/// How one attached connection's upward pump ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Up {
    /// The shim finished its side of the stream.
    Fin,
    /// A frame over the cap.
    Limit,
    /// The stream or the child's stdin broke.
    Gone,
    /// The lease moved to another connection and the drain passed.
    Rolled,
    /// The lease ended elsewhere.
    Ended,
}

/// The session the lease writes to now. Held weakly: the lease never keeps a session open that its owner let go.
struct Current {
    remote: EndpointId,
    handle: Weak<dyn Session>,
}

/// A session and the key it proved, as iroh's id (what the delegation ledger is keyed by).
pub(crate) type Attached<'a> = (&'a Arc<dyn Session>, EndpointId);

/// One agent session on the helper (see the module doc).
pub(crate) struct Lease {
    pub signer: EndpointId,
    pub kind: String,
    pub project: Option<String>,
    max: usize,
    stats: Arc<Counters>,
    stdin: tokio::sync::Mutex<Option<ChildStdin>>,
    /// The writer of the attached connection; swapped under this lock, so a frame never splits across a rollover.
    down: tokio::sync::Mutex<Option<(Box<dyn SendPipe>, Framing)>>,
    current: Mutex<Current>,
    /// The attachment generation: bumped by each rollover.
    gen: watch::Sender<u64>,
    ended: watch::Sender<Option<LeaseEnd>>,
    /// Set once the end is carried out (connection closed, child stopped).
    finished: watch::Sender<bool>,
    activity: Notify,
}

/// Who a lease is for, as the helper's view of the delegation and the hello gives it.
pub(crate) struct Binding {
    pub signer: EndpointId,
    pub kind: String,
    pub project: Option<String>,
}

impl Lease {
    /// Start a lease on `conn` (its stream's writer `send`, the accept already written) around `child`, and its
    /// driver: the child's stdout to the attached stream, the idle watch and the end.
    pub(crate) fn start(
        binding: Binding,
        mut child: Child,
        (conn, remote): Attached<'_>,
        send: Box<dyn SendPipe>,
        framing: Framing,
        max: usize,
        stats: Arc<Counters>,
    ) -> Option<Arc<Lease>> {
        let stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let lease = Arc::new(Lease {
            signer: binding.signer,
            kind: binding.kind,
            project: binding.project,
            max,
            stats,
            stdin: tokio::sync::Mutex::new(Some(stdin)),
            down: tokio::sync::Mutex::new(Some((send, framing))),
            current: Mutex::new(Current {
                remote,
                handle: Arc::downgrade(conn),
            }),
            gen: watch::Sender::new(0),
            ended: watch::Sender::new(None),
            finished: watch::Sender::new(false),
            activity: Notify::new(),
        });
        let driver = Arc::clone(&lease);
        tokio::spawn(async move {
            let end = tokio::select! {
                end = driver.carry_down(stdout) => end,
                () = driver.idle() => LeaseEnd::Idle,
                end = driver.wait_ended() => end,
            };
            driver.finish(end, child).await;
        });
        Some(lease)
    }

    fn current(&self) -> std::sync::MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// End the lease with `end` (the first end wins).
    pub(crate) fn end(&self, end: LeaseEnd) {
        self.ended.send_if_modified(|now| {
            let first = now.is_none();
            if first {
                *now = Some(end);
            }
            first
        });
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.ended.borrow().is_some()
    }

    async fn wait_ended(&self) -> LeaseEnd {
        let mut rx = self.ended.subscribe();
        loop {
            if let Some(end) = *rx.borrow_and_update() {
                return end;
            }
            if rx.changed().await.is_err() {
                return LeaseEnd::Lost;
            }
        }
    }

    /// Wait until the end is carried out (the attached connection closed with its code, the child stopped).
    pub(crate) async fn wait_finished(&self) {
        let mut rx = self.finished.subscribe();
        let _done = rx.wait_for(|done| *done).await.map(|_| ());
    }

    fn is_current(&self, gen: u64) -> bool {
        *self.gen.borrow() == gen
    }

    async fn idle(&self) {
        while tokio::time::timeout(IDLE, self.activity.notified())
            .await
            .is_ok()
        {}
    }

    /// The child's stdout lines, each one frame to the attached stream.
    async fn carry_down(&self, stdout: ChildStdout) -> LeaseEnd {
        let mut stdout = BufReader::new(stdout);
        loop {
            let line = match read_line(&mut stdout, self.max).await {
                Ok(Some(line)) => line,
                Ok(None) => {
                    if let Some((send, _)) = self.down.lock().await.as_mut() {
                        let _finished = send.finish();
                    }
                    return LeaseEnd::Done;
                }
                Err(FrameError::TooLarge(_)) => {
                    bump(&self.stats.limit, 1);
                    return LeaseEnd::Limit;
                }
                Err(_) => return LeaseEnd::Lost,
            };
            if line.is_empty() {
                continue;
            }
            self.activity.notify_one();
            let mut down = self.down.lock().await;
            let Some((send, framing)) = down.as_mut() else {
                return LeaseEnd::Lost;
            };
            if write_frame(send.as_mut(), *framing, &line, self.max)
                .await
                .is_err()
            {
                return LeaseEnd::Lost;
            }
            bump(&self.stats.frames_down, 1);
            bump(&self.stats.bytes_down, line.len() as u64);
        }
    }

    /// Carry out `end`: close the attached connection with its code (after a plain end, once the shim has closed or
    /// two seconds passed) and stop the child.
    async fn finish(&self, end: LeaseEnd, mut child: Child) {
        self.end(end);
        if end == LeaseEnd::Idle {
            bump(&self.stats.idle, 1);
        }
        let conn = self.current().handle.upgrade();
        let (code, reason) = end.close();
        if let Some(conn) = &conn {
            if end == LeaseEnd::Done {
                let _read = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
            }
            conn.close(code, reason);
        }
        if end != LeaseEnd::Done
            || tokio::time::timeout(Duration::from_secs(2), child.wait())
                .await
                .is_err()
        {
            let _killed = child.kill().await;
        }
        self.finished.send_replace(true);
    }

    /// Move the lease to `conn` (its stream's writer `send`, the new accept already written). Returns the old
    /// connection's key and the new generation, or None when the lease already ended.
    pub(crate) async fn roll(
        &self,
        (conn, remote): Attached<'_>,
        send: Box<dyn SendPipe>,
        framing: Framing,
    ) -> Option<(EndpointId, u64)> {
        let mut down = self.down.lock().await;
        if self.is_ended() {
            return None;
        }
        if let Some((mut old, _)) = down.replace((send, framing)) {
            let _finished = old.finish();
        }
        let old_remote = {
            let mut current = self.current();
            let old = current.remote;
            *current = Current {
                remote,
                handle: Arc::downgrade(conn),
            };
            old
        };
        let gen = *self.gen.borrow() + 1;
        self.gen.send_replace(gen);
        drop(down);
        Some((old_remote, gen))
    }

    /// One attached connection's upward pump: its frames to the child's stdin as lines, until the shim finishes its
    /// side, a frame breaks the cap, the lease moves on (after [`ROLL_DRAIN`]) or ends.
    async fn carry_up(&self, mut recv: FrameReader, framing: Framing, gen: u64) -> Up {
        let mut gens = self.gen.subscribe();
        let rolled = async {
            // The watch's read guard is dropped at once: a later rollover writes the generation while this sleeps.
            let _moved = gens.wait_for(|now| *now != gen).await.map(|_| ());
            tokio::time::sleep(ROLL_DRAIN).await;
        };
        let ended = self.wait_ended();
        tokio::pin!(rolled, ended);
        loop {
            let frame = tokio::select! {
                read = read_frame(&mut recv, framing, self.max) => read,
                () = &mut rolled => return Up::Rolled,
                _end = &mut ended => return Up::Ended,
            };
            let frame = match frame {
                Ok(Some(frame)) => frame,
                Ok(None) => return Up::Fin,
                Err(FrameError::TooLarge(_)) => return Up::Limit,
                Err(_) => return Up::Gone,
            };
            self.activity.notify_one();
            if frame.contains(&b'\n') {
                bump(&self.stats.dropped, 1);
                continue;
            }
            let mut stdin = self.stdin.lock().await;
            let Some(writer) = stdin.as_mut() else {
                return Up::Gone;
            };
            if write_line(writer, &frame).await.is_err() {
                return Up::Gone;
            }
            bump(&self.stats.frames_up, 1);
            bump(&self.stats.bytes_up, frame.len() as u64);
        }
    }

    /// Serve one attached connection until its part is over: the current connection until the lease is finished, a
    /// rolled-away one until it has drained.
    pub(crate) async fn serve(
        &self,
        conn: &dyn Session,
        recv: FrameReader,
        framing: Framing,
        gen: u64,
    ) {
        let up = self.carry_up(recv, framing, gen).await;
        let current = self.is_current(gen);
        match up {
            // The host closed its side: the child gets its EOF and the lease ends when the child's output does.
            Up::Fin if current => {
                if let Some(mut stdin) = self.stdin.lock().await.take() {
                    let _closed = stdin.shutdown().await;
                }
            }
            Up::Limit => {
                bump(&self.stats.limit, 1);
                self.end(LeaseEnd::Limit);
                conn.close(LIMIT, b"limit");
            }
            Up::Gone if current => self.end(LeaseEnd::Lost),
            Up::Fin | Up::Gone | Up::Rolled => {
                let _read = tokio::time::timeout(ROLL_DRAIN, conn.closed()).await;
                conn.close(DONE, b"rolled");
                return;
            }
            Up::Ended => {}
        }
        if self.is_current(gen) || self.is_ended() {
            self.wait_finished().await;
        }
    }
}

/// Why a resume was refused.
pub(crate) enum Refused {
    /// Unknown, expired, or its lease is gone: refused `resume`, nothing else happens.
    Unknown,
    /// Spent already, or presented from another binding: refused `resume`, and the lease is burned.
    Burned(Arc<Lease>),
}

struct Entry {
    lease: Weak<Lease>,
    spent: bool,
    until: u64,
}

/// The resume secrets the helper has handed out, by their BLAKE3 hash (the secret itself is never kept).
#[derive(Default)]
pub(crate) struct Secrets {
    by_hash: Mutex<HashMap<[u8; 32], Entry>>,
}

impl Secrets {
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], Entry>> {
        self.by_hash.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A fresh secret: its raw bytes and its wire form.
    pub(crate) fn mint() -> Option<([u8; RESUME_LEN], String)> {
        let mut raw = [0u8; RESUME_LEN];
        SystemRandom::new().fill(&mut raw).ok()?;
        let word = b64url(&raw);
        Some((raw, word))
    }

    /// Bind `raw` to `lease`, honored until `until` (unix seconds).
    pub(crate) fn register(&self, raw: &[u8; RESUME_LEN], lease: &Arc<Lease>, until: u64) {
        let mut table = self.table();
        table.retain(|_, e| e.lease.upgrade().is_some_and(|l| !l.is_ended()));
        table.insert(
            *blake3::hash(raw).as_bytes(),
            Entry {
                lease: Arc::downgrade(lease),
                spent: false,
                until,
            },
        );
    }

    /// Spend `word` for a hello from `binding` at `now`: the lease it moves, or why not.
    pub(crate) fn take(
        &self,
        word: &str,
        binding: &Binding,
        now: u64,
    ) -> Result<Arc<Lease>, Refused> {
        let raw = unb64url(word).filter(|raw| raw.len() == RESUME_LEN);
        let Some(raw) = raw else {
            return Err(Refused::Unknown);
        };
        let mut table = self.table();
        table.retain(|_, e| e.lease.upgrade().is_some_and(|l| !l.is_ended()));
        let Some(entry) = table.get_mut(blake3::hash(&raw).as_bytes()) else {
            return Err(Refused::Unknown);
        };
        let Some(lease) = entry.lease.upgrade() else {
            return Err(Refused::Unknown);
        };
        let bound = lease.signer == binding.signer
            && lease.kind == binding.kind
            && lease.project == binding.project;
        if entry.spent || !bound {
            entry.spent = true;
            return Err(Refused::Burned(lease));
        }
        if entry.until < now {
            return Err(Refused::Unknown);
        }
        entry.spent = true;
        Ok(lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roll_in_leads_by_five_minutes_or_halves_a_short_life() {
        assert_eq!(roll_in(1_000 + 3_900, 1_000), 3_600);
        assert_eq!(roll_in(1_000 + 600, 1_000), 300);
        assert_eq!(roll_in(1_000 + 4, 1_000), 2);
        assert_eq!(roll_in(900, 1_000), 0);
    }

    #[test]
    fn a_minted_secret_is_22_base64url_characters_and_round_trips() {
        let (raw, word) = Secrets::mint().unwrap();
        assert_eq!(word.len(), 22);
        assert_eq!(unb64url(&word).unwrap(), raw.to_vec());
        assert!(unb64url("not base64!").is_none());
    }
}
