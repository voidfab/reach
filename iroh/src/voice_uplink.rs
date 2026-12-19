//! The helper's uplink: split out of `voice_bridge.rs` to keep that file under the length cap.
//! Mic frames are fenced by epoch, decoded the moment each is next in `seq`, and a gap waits at most
//! [`super::GAP_WAIT`] before FEC or concealment fills it.

use std::time::Instant;

use bytes::Bytes;

use super::super::opus::{Filled, OpusError, VoiceDecoder, FRAME};
use super::super::MIC_HISTORY;
use super::super::{seq_at_or_after, Fence, Header, Kind, ServeStats, Verdict};
use super::{add, nanos, FILL_MAX, GAP_WAIT, HOLD_MAX};
use crate::helper_log::Value;

/// One session's mic accounting, for the helper's `ended` line (the shared [`ServeStats`] add up
/// every session and cannot say how often a real hold loses datagrams).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MicCounts {
    /// Fresh mic frames taken (datagrams and the media stream).
    pub fresh: u64,
    /// Uplink frames concealed (or silence past the fade): what a lost frame cost.
    pub concealed_up: u64,
    /// Frames that arrived after their slot was filled (a resend's copies of what was held, a late datagram).
    pub late_up: u64,
    /// Mic frames that came on the client's media stream.
    pub stream_up: u64,
    /// Times the helper asked the client to move its mic onto the stream.
    pub switched_up: u64,
    /// Of those asks, the ones for frames a mark or a gap named as lost (the stall watch alone is not one).
    pub resends: u64,
}

impl MicCounts {
    /// The fields of the helper's `ended` line (closed numbers).
    pub fn fields(&self) -> [(&'static str, Value); 6] {
        [
            ("fresh", Value::Number(self.fresh)),
            ("concealed_up", Value::Number(self.concealed_up)),
            ("late_up", Value::Number(self.late_up)),
            ("stream_up", Value::Number(self.stream_up)),
            ("switched_up", Value::Number(self.switched_up)),
            ("resends", Value::Number(self.resends)),
        ]
    }
}

/// The uplink: fence, sequence, the jitter rule's gap wait and the decoder. Pure: the caller feeds it frames and the
/// clock.
pub struct Uplink {
    /// This session's mic counts.
    pub mic: MicCounts,
    decoder: VoiceDecoder,
    fence: Fence,
    next: Option<u32>,
    /// Frames ahead of `next`; `None` marks a stale frame's slot, consumed without output.
    held: Vec<(u32, Option<Bytes>)>,
    gap_since: Option<Instant>,
    /// The `seq` the session's first mic frame carries ([`Uplink::expect_from`]), until the uplink has moved
    /// past it: a gap there is a burst whose first frames never came.
    head: Option<u32>,
    /// The open gap waits for a resend the helper asked for, until then, instead of [`GAP_WAIT`].
    resend_until: Option<Instant>,
    stats: ServeStats,
}

impl Uplink {
    pub fn new(stats: ServeStats) -> Result<Self, OpusError> {
        Ok(Uplink {
            mic: MicCounts::default(),
            decoder: VoiceDecoder::new()?,
            fence: Fence::default(),
            next: None,
            held: Vec::new(),
            gap_since: None,
            head: None,
            resend_until: None,
            stats,
        })
    }

    /// The session's first mic frame carries `seq` (Vulpine's client starts each session at 0,
    /// reach-voice.v1). Frames that arrive ahead of it open a gap at the head ([`Uplink::resend_gap`]) instead of
    /// starting the uplink where the first arrival happens to be: a burst's lost first frames are then asked for
    /// again, not skipped unseen.
    pub fn expect_from(&mut self, seq: u32) {
        if self.next.is_none() {
            self.next = Some(seq);
            self.head = Some(seq);
        }
    }

    /// Whether the open gap is one the uplink would otherwise skip unheard, so the helper asks the client to
    /// resend it: at the session's head (frames came, the first did not, nothing was handed on), or longer than
    /// [`FILL_MAX`] (the jitter rule resyncs past such a hole without filling it). A shorter gap after the head is the
    /// jitter rule's: FEC or
    /// concealment after [`GAP_WAIT`].
    pub fn resend_gap(&self) -> bool {
        self.gap_since.is_some() && self.resend_until.is_none() && self.unheard()
    }

    fn unheard(&self) -> bool {
        let at_head = self.head.is_some() && self.head == self.next;
        at_head || self.missing().is_some_and(|missing| missing > FILL_MAX)
    }

    /// The frames missing before the lowest held one.
    fn missing(&self) -> Option<u32> {
        let next = self.next?;
        self.held.iter().map(|(s, _)| s.wrapping_sub(next)).min()
    }

    /// The client was asked to resend from [`Uplink::next_seq`]: the open gap waits until `until` for it, and frames
    /// behind it are held up to [`MIC_HISTORY`] instead of [`HOLD_MAX`].
    pub fn wait_for_resend(&mut self, until: Instant) {
        self.resend_until = Some(until);
    }

    /// One datagram from the client; returns the 20 ms PCM16 frames now ready for the gateway, in order.
    pub fn push(&mut self, header: &Header, packet: Bytes, now: Instant) -> Vec<Vec<i16>> {
        let mut out = Vec::new();
        let c = &self.stats.0;
        if header.kind == Kind::Reply {
            // A client never sends reply frames.
            return out;
        }
        let before = self.fence.epoch(header.kind);
        if self.fence.admit(header) == Verdict::Stale {
            add(&c.stale, 1);
            // A stale frame's slot is no gap in the newer epoch: consumed, never concealed.
            if header.kind == Kind::Mic {
                if let Some(next) = self.next {
                    if seq_at_or_after(header.seq, next) {
                        self.hold(header.seq, None);
                        self.drain(&mut out);
                    }
                }
            }
            self.rearm(now);
            return out;
        }
        add(&c.fresh, 1);
        self.mic.fresh += 1;
        if header.kind != Kind::Mic {
            // The bridge carries the mic; the echo reference's PCM path is later work.
            return out;
        }
        if before.is_some() && before != Some(header.epoch) {
            // A newer mic epoch (a barge-in): nothing of the older one is waited for or filled.
            self.held.clear();
            self.gap_since = None;
            self.resend_until = None;
            self.next = Some(header.seq);
        }
        let next = *self.next.get_or_insert(header.seq);
        if header.seq == next {
            self.decode_into(&packet, &mut out);
            self.next = Some(next.wrapping_add(1));
            self.drain(&mut out);
        } else if !seq_at_or_after(header.seq, next) {
            add(&c.late_up, 1);
            self.mic.late_up += 1;
        } else {
            self.hold(header.seq, Some(packet));
            // A burst outruns the jitter rule's hold; frames behind a gap to be resent, or behind a resend, are kept.
            let most = if self.resend_until.is_some() || self.unheard() {
                MIC_HISTORY
            } else {
                HOLD_MAX
            };
            if self.held.len() > most {
                self.fill_gap(&mut out);
            }
        }
        self.rearm(now);
        out
    }

    /// The hole the uplink waits behind, as the range a resend ask names: from the next `seq` it lacks up to the
    /// lowest frame it already holds (not included). None when nothing is held ahead of a gap, and the ask then
    /// names no end (everything from the first frame it lacks, as before).
    pub fn hole(&self) -> Option<(u32, u32)> {
        let next = self.next?;
        let lowest = self
            .held
            .iter()
            .map(|(s, _)| *s)
            .min_by_key(|s| s.wrapping_sub(next))?;
        (lowest != next).then_some((next, lowest))
    }

    /// One past the highest frame the uplink holds ahead of its gap (a mark naming more than this has a tail
    /// the hole's resend would not cover).
    pub fn held_through(&self) -> Option<u32> {
        let next = self.next?;
        self.held
            .iter()
            .map(|(s, _)| *s)
            .max_by_key(|s| s.wrapping_sub(next))
            .map(|s| s.wrapping_add(1))
    }

    /// The next mic `seq` the uplink waits for (a [`super::super::MediaMode`] asks the client to resend from it).
    pub fn next_seq(&self) -> Option<u32> {
        self.next
    }

    /// When the open gap's wait ends, if there is one.
    pub fn deadline(&self) -> Option<Instant> {
        self.gap_since
            .map(|since| self.resend_until.unwrap_or(since + GAP_WAIT))
    }

    /// Fill the gap whose wait has ended (FEC from the next frame, else concealment) and hand on what follows it.
    pub fn on_deadline(&mut self, now: Instant) -> Vec<Vec<i16>> {
        let mut out = Vec::new();
        if self.deadline().is_some_and(|at| at <= now) {
            self.fill_gap(&mut out);
            self.gap_since = None;
            self.resend_until = None;
            self.rearm(now);
        }
        out
    }

    fn hold(&mut self, seq: u32, packet: Option<Bytes>) {
        if !self.held.iter().any(|(s, _)| *s == seq) {
            self.held.push((seq, packet));
        }
    }

    fn rearm(&mut self, now: Instant) {
        if self.next != self.head {
            self.head = None;
        }
        if self.held.is_empty() {
            self.gap_since = None;
            self.resend_until = None;
        } else if self.gap_since.is_none() {
            self.gap_since = Some(now);
        }
    }

    fn drain(&mut self, out: &mut Vec<Vec<i16>>) {
        while let Some(next) = self.next {
            let Some(at) = self.held.iter().position(|(s, _)| *s == next) else {
                break;
            };
            let (_, packet) = self.held.swap_remove(at);
            if let Some(packet) = packet {
                self.decode_into(&packet, out);
            }
            self.next = Some(next.wrapping_add(1));
        }
    }

    fn fill_gap(&mut self, out: &mut Vec<Vec<i16>>) {
        let Some(next) = self.next else {
            return;
        };
        let Some(lowest) = self
            .held
            .iter()
            .map(|(s, _)| *s)
            .min_by_key(|s| s.wrapping_sub(next))
        else {
            return;
        };
        let missing = lowest.wrapping_sub(next);
        if missing <= FILL_MAX {
            let follower = self
                .held
                .iter()
                .find(|(s, _)| *s == lowest)
                .and_then(|(_, p)| p.clone());
            for i in 0..missing {
                let next_packet = if i + 1 == missing {
                    follower.as_deref()
                } else {
                    None
                };
                self.fill_into(next_packet, out);
            }
        }
        self.next = Some(lowest);
        self.drain(out);
    }

    fn decode_into(&mut self, packet: &[u8], out: &mut Vec<Vec<i16>>) {
        let started = Instant::now();
        let mut pcm = vec![0i16; FRAME];
        if self.decoder.decode(packet, &mut pcm).is_err() {
            // A packet the decoder refuses is a lost frame.
            add(&self.stats.0.decode_ns, nanos(started));
            self.fill_into(None, out);
            return;
        }
        add(&self.stats.0.decode_ns, nanos(started));
        add(&self.stats.0.up_frames, 1);
        out.push(pcm);
    }

    fn fill_into(&mut self, next: Option<&[u8]>, out: &mut Vec<Vec<i16>>) {
        let started = Instant::now();
        let mut pcm = vec![0i16; FRAME];
        let filled = self.decoder.fill_missing(next, &mut pcm);
        add(&self.stats.0.decode_ns, nanos(started));
        match filled {
            Ok(Filled::Fec) => add(&self.stats.0.fec_up, 1),
            Ok(Filled::Concealed | Filled::Silence) => {
                add(&self.stats.0.concealed_up, 1);
                self.mic.concealed_up += 1;
            }
            Err(_) => {
                pcm.fill(0);
                add(&self.stats.0.concealed_up, 1);
                self.mic.concealed_up += 1;
            }
        }
        add(&self.stats.0.up_frames, 1);
        out.push(pcm);
    }
}
