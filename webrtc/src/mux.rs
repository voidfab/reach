//! One connection's streams and datagrams, between its owner and the engine that drives its packets.
//!
//! A WebRTC connection gives the door two data channels and nothing else. [`Link`] turns them into what a
//! [`reach_core::session::Session`] needs: any number of reliable streams, multiplexed as
//! [`reach_core::door_rtc::Frame`]s on the reliable channel, and datagrams on the unreliable one.
//!
//! The owner's side (a session, a pipe) and the engine's side (packets in, packets out) share a [`Link`]:
//!
//! - **Out.** Every frame goes through one ordered queue, so a stream's `Fin` can never pass its data. Data
//!   frames wait for a credit first, which the engine gives back once SCTP has taken the frame: a writer that
//!   outruns the network waits, and nothing piles up without bound.
//! - **In.** The engine hands every frame to [`Link::on_frame`]. What a slow reader has not read is held here, up
//!   to a cap; a session that goes over it is closed, because a data channel cannot be told to wait.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use reach_core::close;
use reach_core::door_rtc::{self, Frame, CHUNK_MAX, DATAGRAM_MAX, REASON_MAX};
use reach_core::session::{BoxFuture, Bytes, DatagramError, Ended, Pipe, RecvPipe, SendPipe};
use tokio::sync::{mpsc, watch, Notify, Semaphore};

/// How many data frames may wait for SCTP at once: at most 512 KiB queued ahead of the network.
const CREDITS: usize = 32;
/// How many datagrams wait in either direction; the oldest is dropped for a newer one.
const DATAGRAMS_QUEUED: usize = 256;
/// The most unread stream bytes an admitted session holds.
const BUFFER_MAX: usize = 8 << 20;
/// The most a session holds before it is admitted: the hello's frames and nothing else.
const EARLY_BUFFER_MAX: usize = 16 << 10;
/// The most streams a session holds open at once.
const STREAMS_OPEN_MAX: usize = 4096;
/// How far ahead of the last stream it opened the far side may name one: every stream between is opened with it.
const STREAMS_AHEAD_MAX: u32 = 256;

/// One frame on its way to the reliable channel.
pub(crate) struct Out {
    pub bytes: Vec<u8>,
    /// The frame took a credit; the engine gives it back once SCTP has the frame.
    pub credit: bool,
    /// The session's last frame: its close.
    pub close: bool,
}

#[derive(Clone)]
enum Phase {
    Opening,
    Ready,
    Ended(Ended),
}

#[derive(Default)]
struct Stream {
    unread: VecDeque<u8>,
    /// The far side wrote its last byte.
    fin: bool,
    /// The far side abandoned its side: reading fails with this code.
    reset: Option<u32>,
    /// The far side reads no more: writing fails with this code.
    stopped: Option<u32>,
    /// Nobody here reads this stream (any more); what arrives is dropped.
    recv_gone: bool,
    /// Nobody here writes this stream (any more).
    send_gone: bool,
}

#[derive(Default)]
struct State {
    streams: HashMap<u32, Stream>,
    /// How many two-way and one-way streams the far side has opened. A frame for a lower one that is gone here
    /// opens nothing.
    theirs: [u32; 2],
    incoming_bi: VecDeque<u32>,
    incoming_uni: VecDeque<u32>,
    next_bi: u32,
    next_uni: u32,
    unread: usize,
    datagrams_in: VecDeque<Bytes>,
    datagrams_out: VecDeque<Bytes>,
}

/// What the two sides of one connection share.
pub(crate) struct Link {
    /// Which end this is. It decides the ids of the streams this end opens.
    by_door: bool,
    out: mpsc::UnboundedSender<Out>,
    credits: Semaphore,
    state: Mutex<State>,
    streams: Notify,
    datagrams: Notify,
    phase: watch::Sender<Phase>,
    /// The door admitted this session's key. Before that the far side may open no stream and send no datagram.
    admitted: AtomicBool,
    /// Something is queued for the engine.
    dirty: AtomicBool,
    wake: Arc<Notify>,
    heard: AtomicU64,
    /// The SHA-256 of the door's certificate on this connection: the one the door serves it, or the one the
    /// client was shown.
    fingerprint: OnceLock<[u8; 32]>,
}

fn lost(why: &str) -> Ended {
    Ended {
        code: None,
        reason: why.to_string(),
    }
}

impl Link {
    pub fn new(by_door: bool, wake: Arc<Notify>) -> (Arc<Link>, mpsc::UnboundedReceiver<Out>) {
        let (out, queued) = mpsc::unbounded_channel();
        let link = Link {
            by_door,
            out,
            credits: Semaphore::new(CREDITS),
            state: Mutex::new(State::default()),
            streams: Notify::new(),
            datagrams: Notify::new(),
            phase: watch::channel(Phase::Opening).0,
            // A client trusts the door by its certificate, before the hello: the door's hello stream is taken.
            admitted: AtomicBool::new(!by_door),
            dirty: AtomicBool::new(false),
            wake,
            heard: AtomicU64::new(0),
            fingerprint: OnceLock::new(),
        };
        (Arc::new(link), queued)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn nudge(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            self.wake.notify_one();
        }
    }

    fn push(&self, frame: &Frame<'_>, credit: bool, close: bool) {
        if let Some(bytes) = frame.encode() {
            // The engine is gone only when the connection is: there is nobody to tell.
            let _gone = self.out.send(Out {
                bytes,
                credit,
                close,
            });
            self.nudge();
        }
    }

    // --- the engine's side ---

    /// Whether something was queued since the last call.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::AcqRel)
    }

    /// Both channels are open: streams and datagrams flow.
    pub fn set_ready(&self) {
        self.phase.send_if_modified(|phase| {
            let opening = matches!(phase, Phase::Opening);
            if opening {
                *phase = Phase::Ready;
            }
            opening
        });
    }

    /// The connection is over. The first reason given is the one kept.
    pub fn end(&self, ended: Ended) {
        let first = self.phase.send_if_modified(|phase| {
            if matches!(phase, Phase::Ended(_)) {
                return false;
            }
            *phase = Phase::Ended(ended.clone());
            true
        });
        if first {
            self.credits.close();
            self.streams.notify_waiters();
            self.datagrams.notify_waiters();
        }
    }

    pub fn refund(&self) {
        self.credits.add_permits(1);
    }

    pub fn note_heard(&self) {
        self.heard.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_fingerprint(&self, fingerprint: [u8; 32]) {
        let _first = self.fingerprint.set(fingerprint);
    }

    pub fn take_datagram(&self) -> Option<Bytes> {
        self.state().datagrams_out.pop_front()
    }

    pub fn on_datagram(&self, bytes: Vec<u8>) {
        if !self.admitted.load(Ordering::Acquire) || bytes.len() > DATAGRAM_MAX {
            return;
        }
        {
            let mut state = self.state();
            if state.datagrams_in.len() >= DATAGRAMS_QUEUED {
                state.datagrams_in.pop_front();
            }
            state.datagrams_in.push_back(Bytes::from(bytes));
        }
        self.datagrams.notify_waiters();
    }

    /// One frame from the far side (never its close, which the engine takes). Err: the far side broke the
    /// contract or went over a cap, with the code and word the session then closes with.
    pub fn on_frame(&self, frame: Frame<'_>) -> Result<(), (u32, &'static str)> {
        let stream = match frame {
            Frame::Data { stream, .. }
            | Frame::Fin { stream }
            | Frame::Reset { stream, .. }
            | Frame::Stop { stream, .. } => stream,
            Frame::Close { .. } => return Ok(()),
        };
        let admitted = self.admitted.load(Ordering::Acquire);
        let mut state = self.state();
        if !state.streams.contains_key(&stream) {
            let theirs = door_rtc::by_door(stream) != self.by_door;
            let one_way = door_rtc::one_way(stream);
            let ordinal = door_rtc::ordinal(stream);
            let opened = state.theirs[usize::from(one_way)];
            if !theirs || ordinal < opened {
                // A frame for a stream that is over here: nothing to do with it.
                return Ok(());
            }
            if !admitted {
                return Err((close::REFUSED, "early stream"));
            }
            let opening = (ordinal - opened) as usize + 1;
            if ordinal - opened >= STREAMS_AHEAD_MAX
                || state.streams.len().saturating_add(opening) > STREAMS_OPEN_MAX
            {
                return Err((close::LIMIT, "streams"));
            }
            // As with a QUIC stream id: naming a stream opens every lower one of its kind too, in order.
            for ordinal in opened..=ordinal {
                let id = door_rtc::stream_id(ordinal, one_way, !self.by_door);
                state.streams.insert(
                    id,
                    Stream {
                        send_gone: one_way,
                        ..Stream::default()
                    },
                );
                if one_way {
                    state.incoming_uni.push_back(id);
                } else {
                    state.incoming_bi.push_back(id);
                }
            }
            state.theirs[usize::from(one_way)] = ordinal + 1;
        }
        let cap = if admitted {
            BUFFER_MAX
        } else {
            EARLY_BUFFER_MAX
        };
        let mut added = 0;
        let mut dropped = 0;
        if let Frame::Data { bytes, .. } = frame {
            let writable = state
                .streams
                .get(&stream)
                .is_some_and(|e| !e.recv_gone && !e.fin && e.reset.is_none());
            if writable && state.unread.saturating_add(bytes.len()) > cap {
                drop(state);
                self.streams.notify_waiters();
                return Err((close::LIMIT, "unread"));
            }
        }
        if let Some(entry) = state.streams.get_mut(&stream) {
            match frame {
                Frame::Data { bytes, .. }
                    if !entry.recv_gone && !entry.fin && entry.reset.is_none() =>
                {
                    entry.unread.extend(bytes);
                    added = bytes.len();
                }
                Frame::Fin { .. } => entry.fin = true,
                Frame::Reset { code, .. } => {
                    entry.reset = Some(code);
                    dropped = entry.unread.len();
                    entry.unread.clear();
                }
                Frame::Stop { code, .. } => entry.stopped = Some(code),
                _ => {}
            }
        }
        state.unread = state.unread.saturating_add(added).saturating_sub(dropped);
        drop(state);
        self.streams.notify_waiters();
        Ok(())
    }

    // --- the owner's side ---

    pub fn fingerprint(&self) -> Option<[u8; 32]> {
        self.fingerprint.get().copied()
    }

    pub fn heard(&self) -> u64 {
        self.heard.load(Ordering::Relaxed)
    }

    /// The door admitted this session's key.
    pub fn admit(&self) {
        self.admitted.store(true, Ordering::Release);
    }

    pub fn ended(&self) -> Option<Ended> {
        match &*self.phase.borrow() {
            Phase::Ended(ended) => Some(ended.clone()),
            _ => None,
        }
    }

    /// Resolves when both channels are open; Err when the connection ended first.
    pub async fn ready(&self) -> Result<(), Ended> {
        let mut phase = self.phase.subscribe();
        loop {
            match &*phase.borrow_and_update() {
                Phase::Ready => return Ok(()),
                Phase::Ended(ended) => return Err(ended.clone()),
                Phase::Opening => {}
            }
            if phase.changed().await.is_err() {
                return Err(lost("lost"));
            }
        }
    }

    pub async fn closed(&self) -> Ended {
        let mut phase = self.phase.subscribe();
        loop {
            if let Phase::Ended(ended) = &*phase.borrow_and_update() {
                return ended.clone();
            }
            if phase.changed().await.is_err() {
                return lost("lost");
            }
        }
    }

    /// Close the session: the far side is told the code and the reason, and this side reads `here`.
    fn shut(&self, code: u32, reason: &str, here: Ended) {
        if self.ended().is_some() {
            return;
        }
        self.end(here);
        let mut cut = reason.len().min(REASON_MAX);
        while !reason.is_char_boundary(cut) {
            cut -= 1;
        }
        self.push(
            &Frame::Close {
                code,
                reason: &reason[..cut],
            },
            false,
            true,
        );
    }

    /// Close the session from this side.
    pub fn close(&self, code: u32, reason: &[u8]) {
        self.shut(code, &String::from_utf8_lossy(reason), lost("closed here"));
    }

    /// Close the session because the far side broke the contract: both sides read the code.
    pub fn fail(&self, code: u32, word: &str) {
        self.shut(
            code,
            word,
            Ended {
                code: Some(code),
                reason: word.to_string(),
            },
        );
    }

    /// A new stream this end opens: its id. The far side sees it at its first frame.
    pub fn open(&self, one_way: bool) -> Result<u32, Ended> {
        if let Some(ended) = self.ended() {
            return Err(ended);
        }
        let mut state = self.state();
        if state.streams.len() >= STREAMS_OPEN_MAX {
            return Err(lost("too many streams"));
        }
        let next = if one_way {
            &mut state.next_uni
        } else {
            &mut state.next_bi
        };
        if *next > (u32::MAX >> 2) {
            return Err(lost("too many streams"));
        }
        let stream = door_rtc::stream_id(*next, one_way, self.by_door);
        *next += 1;
        state.streams.insert(
            stream,
            Stream {
                recv_gone: one_way,
                ..Stream::default()
            },
        );
        drop(state);
        Ok(stream)
    }

    /// The next stream the far side opened: its id.
    pub async fn accept(&self, one_way: bool) -> Result<u32, Ended> {
        loop {
            let waiting = self.streams.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            {
                let mut state = self.state();
                let queue = if one_way {
                    &mut state.incoming_uni
                } else {
                    &mut state.incoming_bi
                };
                if let Some(stream) = queue.pop_front() {
                    return Ok(stream);
                }
            }
            if let Some(ended) = self.ended() {
                return Err(ended);
            }
            waiting.await;
        }
    }

    /// The writing half of `stream`. Made once per stream.
    pub fn send_half(self: &Arc<Self>, stream: u32) -> Box<dyn SendPipe> {
        Box::new(SendHalf {
            link: Arc::clone(self),
            stream,
            done: false,
        })
    }

    /// The reading half of `stream`. Made once per stream.
    pub fn recv_half(self: &Arc<Self>, stream: u32) -> Box<dyn RecvPipe> {
        Box::new(RecvHalf {
            link: Arc::clone(self),
            stream,
            done: false,
        })
    }

    /// Both halves of a two-way stream.
    pub fn pipe(self: &Arc<Self>, stream: u32) -> Pipe {
        Pipe {
            send: self.send_half(stream),
            recv: self.recv_half(stream),
        }
    }

    pub fn send_datagram(&self, bytes: Bytes) -> Result<(), DatagramError> {
        if bytes.len() > DATAGRAM_MAX {
            return Err(DatagramError::TooLarge);
        }
        if self.ended().is_some() {
            return Err(DatagramError::Closed);
        }
        {
            let mut state = self.state();
            if state.datagrams_out.len() >= DATAGRAMS_QUEUED {
                state.datagrams_out.pop_front();
            }
            state.datagrams_out.push_back(bytes);
        }
        self.nudge();
        Ok(())
    }

    pub async fn recv_datagram(&self) -> Result<Bytes, Ended> {
        loop {
            let waiting = self.datagrams.notified();
            tokio::pin!(waiting);
            waiting.as_mut().enable();
            if let Some(bytes) = self.state().datagrams_in.pop_front() {
                return Ok(bytes);
            }
            if let Some(ended) = self.ended() {
                return Err(ended);
            }
            waiting.await;
        }
    }

    /// One side of a stream is finished with here. The entry goes once both are.
    fn leave(&self, stream: u32, recv: bool) {
        let mut state = self.state();
        let Some(entry) = state.streams.get_mut(&stream) else {
            return;
        };
        let mut dropped = 0;
        if recv {
            entry.recv_gone = true;
            dropped = entry.unread.len();
            entry.unread.clear();
        } else {
            entry.send_gone = true;
        }
        let both = entry.recv_gone && entry.send_gone;
        state.unread -= dropped;
        if both {
            state.streams.remove(&stream);
        }
    }
}

/// The writing half of one stream.
pub(crate) struct SendHalf {
    link: Arc<Link>,
    stream: u32,
    done: bool,
}

impl SendHalf {
    /// Why this half is over, if it is: the session ended, or its last byte is written.
    fn over(&self) -> Option<Ended> {
        self.link
            .ended()
            .or_else(|| self.done.then(|| lost("the stream is finished")))
    }

    /// Why this half cannot write, if it cannot.
    fn refused(&self) -> Option<Ended> {
        if let Some(over) = self.over() {
            return Some(over);
        }
        let stopped = self
            .link
            .state()
            .streams
            .get(&self.stream)
            .and_then(|entry| entry.stopped);
        stopped.map(|code| Ended {
            code: Some(code),
            reason: "the stream was stopped".to_string(),
        })
    }
}

impl SendPipe for SendHalf {
    fn write_all<'a>(&'a mut self, bytes: &'a [u8]) -> BoxFuture<'a, Result<(), Ended>> {
        Box::pin(async move {
            for chunk in bytes.chunks(CHUNK_MAX) {
                if let Some(refused) = self.refused() {
                    return Err(refused);
                }
                match self.link.credits.acquire().await {
                    Ok(credit) => credit.forget(),
                    Err(_) => return Err(self.link.ended().unwrap_or_else(|| lost("lost"))),
                }
                let frame = Frame::Data {
                    stream: self.stream,
                    bytes: chunk,
                };
                self.link.push(&frame, true, false);
            }
            Ok(())
        })
    }

    /// A far side that has stopped reading does not fail this, as on a QUIC stream: it may have left because it
    /// has every byte it needs, as a client does once it has read the door's verdict.
    fn finish(&mut self) -> Result<(), Ended> {
        if let Some(over) = self.over() {
            return Err(over);
        }
        self.done = true;
        self.link.push(
            &Frame::Fin {
                stream: self.stream,
            },
            false,
            false,
        );
        Ok(())
    }

    fn reset(&mut self, code: u32) {
        if !self.done {
            self.done = true;
            let frame = Frame::Reset {
                stream: self.stream,
                code,
            };
            self.link.push(&frame, false, false);
        }
    }
}

/// A writer that is dropped has written its last byte: the far side reads to the end.
impl Drop for SendHalf {
    fn drop(&mut self) {
        if !self.done {
            self.link.push(
                &Frame::Fin {
                    stream: self.stream,
                },
                false,
                false,
            );
        }
        self.link.leave(self.stream, false);
    }
}

/// The reading half of one stream.
pub(crate) struct RecvHalf {
    link: Arc<Link>,
    stream: u32,
    done: bool,
}

impl RecvPipe for RecvHalf {
    fn read<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<Option<usize>, Ended>> {
        Box::pin(async move {
            loop {
                let waiting = self.link.streams.notified();
                tokio::pin!(waiting);
                waiting.as_mut().enable();
                {
                    let mut state = self.link.state();
                    let Some(entry) = state.streams.get_mut(&self.stream) else {
                        return Ok(None);
                    };
                    if !entry.unread.is_empty() {
                        let n = buf.len().min(entry.unread.len());
                        for (slot, byte) in buf.iter_mut().zip(entry.unread.drain(..n)) {
                            *slot = byte;
                        }
                        state.unread -= n;
                        return Ok(Some(n));
                    }
                    if let Some(code) = entry.reset {
                        return Err(Ended {
                            code: Some(code),
                            reason: "the stream was reset".to_string(),
                        });
                    }
                    if entry.fin {
                        self.done = true;
                        return Ok(None);
                    }
                }
                if let Some(ended) = self.link.ended() {
                    return Err(ended);
                }
                waiting.await;
            }
        })
    }

    fn stop(&mut self, code: u32) {
        if !self.done {
            self.done = true;
            let frame = Frame::Stop {
                stream: self.stream,
                code,
            };
            self.link.push(&frame, false, false);
            self.link.leave(self.stream, true);
        }
    }
}

/// A reader that is dropped before the stream's end tells the far side to stop sending.
impl Drop for RecvHalf {
    fn drop(&mut self) {
        self.stop(0);
        self.link.leave(self.stream, true);
    }
}

#[cfg(test)]
#[path = "mux_formal_tests.rs"]
mod formal_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// A client that has read the verdict drops the hello's stream, and its `Stop` can reach the door before the
    /// door finishes that stream. The finish must still succeed: a door that reads it as a cut hello closes the
    /// client it has just admitted.
    #[tokio::test]
    async fn a_reader_that_left_after_the_last_byte_does_not_fail_the_finish() {
        let (link, _queued) = Link::new(true, Arc::new(Notify::new()));
        let mut pipe = link.pipe(link.open(false).unwrap());
        pipe.send.write_all(b"the last byte").await.unwrap();
        let stream = door_rtc::stream_id(0, false, true);
        link.on_frame(Frame::Stop { stream, code: 0 }).unwrap();
        assert_eq!(pipe.send.finish(), Ok(()));
        // Writing on is still refused, and so is a finish on a session that is over.
        let refused = pipe.send.write_all(b"more").await;
        assert!(refused.is_err());
        let mut late = link.pipe(link.open(false).unwrap());
        link.end(lost("lost"));
        assert!(late.send.finish().is_err());
    }
}
