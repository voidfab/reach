//! The downlink jitter buffer in the client
//! machine's relay, behind this crate's `voice` feature. It is the only buffer on the reply's leg: the relay hands the
//! loopback Client Core decoded PCM in order and on time, and the Client Core's own lookahead stays at its LAN value.
//!
//! - **Slots.** A reply frame's slot is its `media_ts` over one frame (480 samples) within its epoch. Slot `k` is due
//!   at `clock0 + depth + k * 20 ms`, where `clock0` is the epoch's first arrival less its slot's offset. Nothing is
//!   released before slot 0 is due (the start depth), then each slot goes out the moment it is next and here: the
//!   helper paces at 1.25 times real time after a 200 ms prefill, so frames are usually here early, and an early frame
//!   is handed on early (the Client Core schedules it). A slot still missing when it is due is filled at once: rebuilt
//!   from the next frame's FEC when that frame is here, else concealed by the decoder (the codec's fade after three).
//!   A hole of over [`FILL_MAX`] slots (1 s) before the lowest frame held is skipped, never filled, as the helper's
//!   uplink skips one: a frame's slot is the sender's word, and one frame stamped far ahead must not make the
//!   buffer write an hour of silence.
//! - **Depth.** the jitter rule's adaptive rule: start [`Depths::start_ms`] (40 ms direct, 60 ms relayed), never under
//!   [`Depths::floor_ms`] (20 ms) or over [`Depths::ceiling_ms`] (120 ms direct, 200 ms relayed). It grows one frame
//!   at once when a frame arrives after its slot was filled (a late frame, dropped, never played late), and shrinks by
//!   at most one frame per second toward the target (one frame plus the p95 of the last 2 s of inter-arrival jitter,
//!   rounded up to whole frames), only on a concealed or near-silent slot. Depth moves deadlines, never audio: the
//!   stream is never time-stretched.
//! - **Epochs.** A frame of an older epoch is dropped on arrival ([`super::Fence`]); a frame of a newer one (or
//!   [`Jitter::advance`], from the control stream's `audio_reset` or `turn_started`) first flushes what the current
//!   epoch holds (its tail goes out in order, gaps filled) and then starts the newer epoch clean, with a fresh decoder.
//!   The frame flagged [`super::FLAG_LAST`] ends an epoch: nothing after it is waited for.
//! - **Counts** are closed numbers ([`JitterCounts`]): the `voice_media` trace row's `loss_pct`, `late_pct`,
//!   `fec_recovered`, `concealed` and `depth_ms`. Never audio.
//!
//! Pure: the caller feeds frames and the clock and sends what [`Jitter::poll`] returns.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::Bytes;

use super::bridge::FILL_MAX;
use super::opus::{Filled, OpusError, VoiceDecoder, FRAME};
use super::{epoch_after, Fence, Header, Kind, Verdict, FLAG_LAST, FRAME_MS, FRAME_SAMPLES};

/// One frame's duration.
const FRAME_DUR: Duration = Duration::from_millis(FRAME_MS as u64);
/// The window the target depth's jitter p95 is read over (the last 2 s).
const JITTER_WINDOW: Duration = Duration::from_secs(2);
/// Shrink at most one frame per second.
const SHRINK_EVERY: Duration = Duration::from_secs(1);
/// A slot quieter than this (RMS of PCM16) is near-silent: the depth may shrink on it.
const NEAR_SILENT_RMS: f64 = 300.0;
/// After this many filled slots in a row with nothing held, the epoch is given up as idle (500 ms): its playout stops
/// until a frame of it arrives again (re-anchored), so a lost last frame never conceals forever.
pub const IDLE_AFTER: u32 = 25;
/// The most buffered future frames kept at once per epoch.
const HELD_MAX: usize = 512;
/// The most inter-arrival samples kept inside [`JITTER_WINDOW`].
const GAPS_MAX: usize = 512;

/// the jitter rule's depths for one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Depths {
    pub start_ms: u32,
    pub floor_ms: u32,
    pub ceiling_ms: u32,
}

impl Depths {
    /// A direct (or same-host) path: start 40 ms, never over 120.
    pub const DIRECT: Depths = Depths {
        start_ms: 40,
        floor_ms: 20,
        ceiling_ms: 120,
    };
    /// A relayed path: start 60 ms, never over 200.
    pub const RELAYED: Depths = Depths {
        start_ms: 60,
        floor_ms: 20,
        ceiling_ms: 200,
    };

    /// The depths for a path word (`path_report`'s `via`): `direct` and `local` start as direct; `relay` and an
    /// unknown path as relayed (the safer start).
    pub fn for_via(via: Option<&str>) -> Depths {
        match via {
            Some("direct" | "local") => Depths::DIRECT,
            _ => Depths::RELAYED,
        }
    }
}

/// The jitter buffer's counts: closed numbers only (the `voice_media` row).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct JitterCounts {
    /// Fresh reply frames that arrived (datagram or media stream), duplicates and stale ones excluded.
    pub arrived: u64,
    /// Slots released: decoded, rebuilt or concealed.
    pub released: u64,
    pub decoded: u64,
    pub fec_recovered: u64,
    /// Slots concealed (PLC or the silence past the fade).
    pub concealed: u64,
    /// Frames that arrived after their slot was filled: dropped.
    pub late: u64,
    /// Frames of an older epoch: dropped on arrival.
    pub stale: u64,
    /// Frames already held or already released (a media-stream resend of one that came by datagram).
    pub duplicate: u64,
    /// The longest run of filled slots in a row (FEC or concealed), over the session.
    pub longest_fill_run: u32,
    /// Times the depth grew and shrank.
    pub grew: u64,
    pub shrank: u64,
    /// The depth (ms) when the latest epoch's first slot was due: the `reach_jitter` leg's sample.
    pub depth_at_first_ms: u32,
    /// The depth now.
    pub depth_ms: u32,
}

/// One released slot: its epoch and 20 ms of PCM16.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub epoch: u16,
    pub slot: u32,
    pub pcm: Vec<i16>,
    /// This slot carried [`FLAG_LAST`]: the epoch's reply is complete.
    pub last: bool,
}

struct Frame {
    flags: u8,
    packet: Bytes,
}

/// The downlink jitter buffer (module doc).
pub struct Jitter {
    depths: Depths,
    depth_ms: u32,
    fence: Fence,
    epoch: Option<u16>,
    decoder: Box<VoiceDecoder>,
    clock0: Option<Instant>,
    next_slot: u32,
    held: BTreeMap<u32, Frame>,
    /// The slot that carried FLAG_LAST (or the control stream's end hint), once released: the epoch is done.
    done: bool,
    /// The control stream's word on where an epoch ends ([`Jitter::end_at`]): (epoch, last slot).
    end: Option<(u16, u32)>,
    /// The epoch's last frame has arrived (flagged, or at the end slot): no more frames are coming.
    all_here: bool,
    /// The highest slot of the epoch that arrived.
    top: Option<u32>,
    idle: bool,
    run: u32,
    last_arrival: Option<Instant>,
    gaps: VecDeque<(Instant, Duration)>,
    last_change: Option<Instant>,
    last_seq: Option<u32>,
    counts: JitterCounts,
}

impl Jitter {
    pub fn new(depths: Depths) -> Result<Self, OpusError> {
        Ok(Jitter {
            depths,
            depth_ms: depths.start_ms,
            fence: Fence::default(),
            epoch: None,
            decoder: Box::new(VoiceDecoder::new()?),
            clock0: None,
            next_slot: 0,
            held: BTreeMap::new(),
            done: false,
            end: None,
            all_here: false,
            top: None,
            idle: false,
            run: 0,
            last_arrival: None,
            gaps: VecDeque::new(),
            last_change: None,
            last_seq: None,
            counts: JitterCounts {
                depth_ms: depths.start_ms,
                ..JitterCounts::default()
            },
        })
    }

    pub fn depth_ms(&self) -> u32 {
        self.depth_ms
    }

    pub fn counts(&self) -> JitterCounts {
        self.counts
    }

    /// The epoch being played, None before the first frame.
    pub fn epoch(&self) -> Option<u16> {
        self.epoch
    }

    /// The highest reply `seq` that arrived (a [`super::MediaMode`] asks from the one after it).
    pub fn last_seq(&self) -> Option<u32> {
        self.last_seq
    }

    /// True inside a live epoch: its first frame came and its last has not been released (the fallback's stall watch).
    /// An
    /// epoch the control stream announced (`audio_reset`) is not live until a frame of it arrives.
    pub fn live(&self) -> bool {
        self.clock0.is_some() && !self.done && !self.idle
    }

    /// Inside a live epoch with frames still to come: its last frame has not arrived yet. the fallback's stall watch
    /// reads this,
    /// so a frame lost near a reply's end (filled at its deadline, after the helper sent everything) is no stall.
    /// With the end known, only the last frame missing is no stall either: one lost datagram, nothing behind it.
    pub fn awaiting(&self) -> bool {
        let near_end = match (self.epoch, self.end, self.top) {
            (Some(epoch), Some((end_epoch, end)), Some(top)) => {
                epoch == end_epoch && top.saturating_add(1) >= end
            }
            _ => false,
        };
        self.live() && !self.all_here && !near_end
    }

    /// The epoch's playout is over for now: its last slot went out, or it went idle.
    pub fn finished(&self) -> bool {
        self.done || self.idle
    }

    /// The control stream says `epoch` ends at `slot` (the helper's end of a reply: its last frame is the padded
    /// partial frame's successor). Releasing that slot ends the epoch even when its frame was lost.
    pub fn end_at(&mut self, epoch: u16, slot: u32) {
        self.end = Some((epoch, slot));
        if self.epoch == Some(epoch) {
            if self.next_slot > slot {
                self.done = true;
                self.held.clear();
            }
            if self.held.contains_key(&slot) {
                self.all_here = true;
            }
        }
    }

    /// True once the epoch has a playout clock (its first frame came).
    pub fn started(&self) -> bool {
        self.clock0.is_some()
    }

    /// When `slot` of the current epoch is due, once the epoch has a clock.
    pub fn due_at(&self, slot: u32) -> Option<Instant> {
        self.clock0.map(|clock0| self.due(clock0, slot))
    }

    /// Release every slot up to `last` now, filling the missing ones (FEC first). The relay calls it when the
    /// `audio_chunk` holding those slots is due: a Client Core plays a whole chunk from its first sample, so a frame
    /// inside a chunk is due when the chunk is, not 20 ms per slot later.
    pub fn fill_through(&mut self, last: u32, now: Instant, out: &mut Vec<Released>) {
        if self.clock0.is_none() || self.idle {
            return;
        }
        while !self.done && !self.idle && self.next_slot <= last {
            if self.held.contains_key(&self.next_slot) {
                self.release_held(now, out);
            } else {
                self.fill(out, now);
            }
        }
    }

    /// When the next slot is due (a missing one is filled then), if the epoch is playing.
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.done || self.idle {
            return None;
        }
        let clock0 = self.clock0?;
        Some(self.due(clock0, self.next_slot))
    }

    fn due(&self, clock0: Instant, slot: u32) -> Instant {
        clock0 + Duration::from_millis(u64::from(self.depth_ms)) + FRAME_DUR * slot
    }

    /// The control stream moved the reply epoch (`audio_reset`, `turn_started`): flush the current epoch's tail into
    /// `out` and start `epoch` clean. An epoch that is not newer is ignored.
    pub fn advance(&mut self, epoch: u16, now: Instant, out: &mut Vec<Released>) {
        if self
            .epoch
            .is_some_and(|current| !epoch_after(epoch, current))
        {
            return;
        }
        self.flush(now, out);
        self.start_epoch(epoch);
        self.fence.advance(Kind::Reply, epoch);
    }

    /// One reply frame (by datagram or media stream) at `now`.
    pub fn push(&mut self, header: &Header, packet: Bytes, now: Instant, out: &mut Vec<Released>) {
        if header.kind != Kind::Reply {
            return;
        }
        if self.epoch.is_some_and(|e| epoch_after(e, header.epoch)) {
            self.counts.stale += 1;
            return;
        }
        if self.epoch != Some(header.epoch) {
            self.flush(now, out);
            self.start_epoch(header.epoch);
        }
        let slot = header.media_ts / FRAME_SAMPLES;
        if self.done || self.held.contains_key(&slot) {
            self.counts.duplicate += 1;
            return;
        }
        if slot < self.next_slot {
            if self.idle || self.clock0.is_none() {
                self.counts.duplicate += 1;
            } else {
                // Its slot was already filled: dropped, never played late; the depth grows at once.
                self.counts.late += 1;
                self.grow(now);
            }
            return;
        }
        if self.fence.admit(header) == Verdict::Stale {
            self.counts.stale += 1;
            return;
        }
        self.counts.arrived += 1;
        self.last_seq = Some(match self.last_seq {
            Some(last) if !super::seq_at_or_after(header.seq, last) => last,
            _ => header.seq,
        });
        if let Some(last) = self.last_arrival {
            if self.gaps.len() >= GAPS_MAX {
                self.gaps.pop_front();
            }
            self.gaps.push_back((now, now.duration_since(last)));
        }
        self.last_arrival = Some(now);
        while self
            .gaps
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > JITTER_WINDOW)
        {
            self.gaps.pop_front();
        }
        if self.clock0.is_none() || self.idle {
            // The epoch's first frame (or the first after it went idle): this slot is due one depth from now.
            self.clock0 = Some(now.checked_sub(FRAME_DUR * slot).unwrap_or(now));
            if self.idle {
                self.next_slot = slot;
                self.idle = false;
            }
            self.counts.depth_at_first_ms = self.depth_ms;
            // The shrink clock starts with the first frame: no shrink in the epoch's first second.
            self.last_change.get_or_insert(now);
        }
        if header.flags & FLAG_LAST != 0 || self.end == Some((header.epoch, slot)) {
            self.all_here = true;
        }
        self.top = Some(self.top.map_or(slot, |top| top.max(slot)));
        if self.held.len() >= HELD_MAX {
            let evict = self.held.keys().next_back().copied();
            if evict.is_some_and(|highest| slot < highest) {
                self.held.pop_last();
            } else {
                return;
            }
        }
        self.held.insert(
            slot,
            Frame {
                flags: header.flags,
                packet,
            },
        );
    }

    /// Release what is ready at `now`: each slot that is next and here once slot 0 is due, and each slot whose
    /// deadline passed, filled.
    pub fn poll(&mut self, now: Instant, out: &mut Vec<Released>) {
        let Some(clock0) = self.clock0 else {
            return;
        };
        if self.done || self.idle || now < self.due(clock0, 0) {
            return;
        }
        loop {
            if self.done || self.idle {
                return;
            }
            let slot = self.next_slot;
            if self.held.contains_key(&slot) {
                self.release_held(now, out);
            } else if now >= self.due(clock0, slot) {
                if !self.skip_long_hole() {
                    self.fill(out, now);
                }
            } else {
                return;
            }
        }
    }

    /// The next slot is missing. When the lowest frame held is over [`FILL_MAX`] slots ahead, move to it without
    /// filling and say so; a shorter hole is the caller's to fill.
    fn skip_long_hole(&mut self) -> bool {
        let next = self.next_slot;
        match self.held.range(next..).next() {
            Some((&low, _)) if low - next > FILL_MAX => {
                self.next_slot = low;
                true
            }
            _ => false,
        }
    }

    /// Release every slot up to the highest held one, filling gaps (the epoch is being replaced).
    fn flush(&mut self, now: Instant, out: &mut Vec<Released>) {
        if self.done {
            return;
        }
        while let Some(&top) = self.held.keys().next_back() {
            if self.next_slot > top {
                break;
            }
            if self.held.contains_key(&self.next_slot) {
                self.release_held(now, out);
            } else if !self.skip_long_hole() {
                self.fill(out, now);
            }
        }
    }

    fn start_epoch(&mut self, epoch: u16) {
        self.epoch = Some(epoch);
        self.held.clear();
        self.clock0 = None;
        self.next_slot = 0;
        self.done = false;
        self.all_here = false;
        self.top = None;
        self.idle = false;
        self.run = 0;
        self.last_arrival = None;
        if let Ok(decoder) = VoiceDecoder::new() {
            *self.decoder = decoder;
        }
    }

    fn release_held(&mut self, now: Instant, out: &mut Vec<Released>) {
        let slot = self.next_slot;
        let Some(frame) = self.held.remove(&slot) else {
            return;
        };
        let mut pcm = vec![0i16; FRAME];
        if self.decoder.decode(&frame.packet, &mut pcm).is_ok() {
            self.counts.decoded += 1;
            self.run = 0;
        } else {
            let _filled = self.decoder.fill_missing(None, &mut pcm);
            self.counts.concealed += 1;
            self.note_fill();
        }
        let last = frame.flags & FLAG_LAST != 0;
        self.emit(out, slot, pcm, last, now);
    }

    fn fill(&mut self, out: &mut Vec<Released>, now: Instant) {
        let slot = self.next_slot;
        let next = slot
            .checked_add(1)
            .and_then(|s| self.held.get(&s))
            .map(|f| f.packet.clone());
        let mut pcm = vec![0i16; FRAME];
        match self.decoder.fill_missing(next.as_deref(), &mut pcm) {
            Ok(Filled::Fec) => self.counts.fec_recovered += 1,
            Ok(Filled::Concealed | Filled::Silence) | Err(_) => self.counts.concealed += 1,
        }
        self.note_fill();
        // A filled slot is where the jitter rule lets the depth shrink.
        self.maybe_shrink(now, true);
        self.emit(out, slot, pcm, false, now);
        if self.run >= IDLE_AFTER && self.held.is_empty() {
            self.idle = true;
        }
    }

    fn note_fill(&mut self) {
        self.run += 1;
        self.counts.longest_fill_run = self.counts.longest_fill_run.max(self.run);
    }

    fn emit(
        &mut self,
        out: &mut Vec<Released>,
        slot: u32,
        pcm: Vec<i16>,
        last: bool,
        now: Instant,
    ) {
        if !last && self.run == 0 {
            let quiet = rms(&pcm) < NEAR_SILENT_RMS;
            self.maybe_shrink(now, quiet);
        }
        let last = last || self.epoch.is_some_and(|e| self.end == Some((e, slot)));
        self.counts.released += 1;
        self.next_slot = slot.saturating_add(1);
        if last {
            self.done = true;
            self.held.clear();
        }
        if let Some(epoch) = self.epoch {
            out.push(Released {
                epoch,
                slot,
                pcm,
                last,
            });
        }
    }

    /// the jitter rule's target: one frame plus the p95 of the window's inter-arrival jitter, in whole frames, inside
    /// the depths.
    pub fn target_ms(&self) -> u32 {
        let mut jitter: Vec<u64> = self
            .gaps
            .iter()
            .map(|(_, gap)| {
                u64::try_from(gap.as_micros().abs_diff(FRAME_DUR.as_micros())).unwrap_or(u64::MAX)
            })
            .collect();
        let p95_us = if jitter.is_empty() {
            0
        } else {
            jitter.sort_unstable();
            jitter[((jitter.len() - 1) * 95).div_ceil(100)]
        };
        let frame_us = u64::from(FRAME_MS) * 1000;
        let frames = 1 + p95_us.div_ceil(frame_us);
        let ms = u32::try_from(frames * u64::from(FRAME_MS)).unwrap_or(u32::MAX);
        ms.clamp(self.depths.floor_ms, self.depths.ceiling_ms)
    }

    fn grow(&mut self, now: Instant) {
        let grown = (self.depth_ms + FRAME_MS).min(self.depths.ceiling_ms);
        if grown != self.depth_ms {
            self.depth_ms = grown;
            self.counts.grew += 1;
            self.counts.depth_ms = grown;
        }
        self.last_change = Some(now);
    }

    fn maybe_shrink(&mut self, now: Instant, quiet: bool) {
        if !quiet || self.depth_ms <= self.depths.floor_ms {
            return;
        }
        if self
            .last_change
            .is_none_or(|at| now.saturating_duration_since(at) < SHRINK_EVERY)
        {
            return;
        }
        if self.target_ms() < self.depth_ms {
            self.depth_ms -= FRAME_MS;
            self.counts.shrank += 1;
            self.counts.depth_ms = self.depth_ms;
            self.last_change = Some(now);
        }
    }
}

fn rms(pcm: &[i16]) -> f64 {
    if pcm.is_empty() {
        return 0.0;
    }
    (pcm.iter().map(|s| f64::from(*s).powi(2)).sum::<f64>() / pcm.len() as f64).sqrt()
}

#[cfg(test)]
#[path = "voice_jitter_tests.rs"]
mod tests;
